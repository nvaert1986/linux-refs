// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_sep_test.c - the separators of table 0x21 on a whole volume
 * (F-WR-141): the wrong ones the writer up to 2.0.0-beta6 left are corrected
 * by the first commit, however many they are, and by several commits where
 * table 0x20's ranges have little room; the strict check sees a separator of
 * the right form that is too low, also in the root of a three-level tree.
 * Each case works on a new 3.14 volume with a cluster in use in many
 * containers, so that table 0x21 has many rows with a bitmap. Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wckpt.h"
#include "refs_wtx.h"

/* The first container of the many, behind those of the format */
#define FIRST_CONT	100
/* Containers changed in one commit */
#define PER_COMMIT	300

enum sepmode {
	SEP_OLD,	/* every separator a copy of the last row's key */
	SEP_LOW,	/* the root's first one below the end of that row */
};

/*
 * A volume with an open transaction; @mode and @settle, the allocator's own
 * settle, are for settle_seps()
 */
struct sv {
	struct refs_alloc al;	/* first: the settle's context */
	struct refs_volume *vol;
	struct refs_walloc_ops ops;
	struct refs_wtx tx;
	enum sepmode mode;
	int (*settle)(void *ctx, struct refs_wtx *tx);
};

/* A new volume of @gib GiB, unlinked at once: the device keeps it open */
static struct refs_dev *mkvol(struct kunit *test, u32 gib)
{
	char path[512], size[32], err[512] = "";
	const char *const argv[] = { "mkfs.refs", "-q", "-V", "3.14", "-c",
				     "4096", "--size", size, path, NULL };
	struct refs_mkfs_layout l;
	struct refs_mkfs_target t;
	struct refs_mkfs_opts o;
	struct refs_dev *dev = NULL;
	struct refs_mkfs_in in;
	int fd;

	snprintf(size, sizeof(size), "%llu", (unsigned long long)gib << 30);
	snprintf(path, sizeof(path), "%s/alloc-sep-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(ARRAY_SIZE(argv) - 1,
						   (char *const *)argv, &o, err,
						   sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err,
						  sizeof(err)), 0);
	in = (struct refs_mkfs_in){ .minor = o.minor, .target_bytes = t.bytes,
				    .cluster_size = o.cluster_size,
				    .sector_size = t.sector_size,
				    .min_containers = o.min_containers };
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_build(&o, &t, &l, err, sizeof(err)), 0);
	refs_mkfs_layout_free(&l);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw(path, &dev), 0);
	unlink(path);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	return dev;
}

static struct sv *sv_open(struct kunit *test, struct refs_dev *dev)
{
	struct sv *s = calloc(1, sizeof(*s));
	struct refs_wtx_opts opts = {};

	KUNIT_ASSERT_NOT_NULL(test, s);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &s->vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(s->vol, NULL, &s->al), 0);
	refs_alloc_walloc_ops(&s->ops);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(&s->tx, &s->vol->pc, &s->vol->cmap,
					     &s->vol->sb, &s->ops, &s->al, &opts), 0);
	return s;
}

/* Commits what is open, with the roots every commit has to change */
static int sv_commit(struct sv *s)
{
	int ret = refs_wtx_touch_required(&s->tx,
					  refs_ver_rules(s->al.vkey)->roots);

	return ret ? ret : refs_wtx_commit(&s->tx, true);
}

static void sv_close(struct sv *s)
{
	refs_wtx_release(&s->tx);
	refs_volume_close(s->vol);
	refs_alloc_release(&s->al);
	free(s);
}

/* Takes cluster @off of every @step-th of the @n containers from @from on */
static void take(struct sv *s, u32 from, u32 n, u32 step, u32 off)
{
	struct refs_walloc_place pl;
	u32 k;

	for (k = from; k < from + n; k += step)
		refs_alloc_take_at(&s->al, REFS_WA_DATA,
				   k * s->al.cont_clusters + off, 1, &pl);
}

/* One cluster in use in each of @n containers: a bitmap row for each */
static void fill(struct kunit *test, struct refs_dev *dev, u32 n)
{
	struct sv *s;
	u32 i;

	for (i = 0; i < n; i += PER_COMMIT) {
		s = sv_open(test, dev);
		take(s, FIRST_CONT + i, PER_COMMIT, 1, 5);
		KUNIT_ASSERT_EQ(test, sv_commit(s), 0);
		sv_close(s);
	}
}

/* Gives a separator the key of @s->mode, by the last row left of it */
static int sep_key(struct sv *s, struct refs_wrow *r)
{
	const struct refs_atable *t = &s->al.t[REFS_AT_MEDIUM];
	int i;

	if (!r->key_len)	/* the last row of the root or a last page */
		return 0;
	i = refs_atable_lookup(t, refs_le64(r->key));
	if (i < 0)
		return -EINVAL;
	refs_put_le64(r->key, t->rows[i].start + (s->mode == SEP_LOW));
	refs_put_le64(r->key + 8, s->mode == SEP_LOW ? 1 : t->rows[i].len);
	return 0;
}

/*
 * The settle, then the separators of table 0x21, a tree of three levels, as
 * @s->mode says; every inner page is one of the commit's, so that they are
 * changed in place
 */
static int settle_seps(void *ctx, struct refs_wtx *tx)
{
	struct sv *s = ctx;
	struct refs_wnode *root, *in;
	struct refs_pageref ref;
	int ret = s->settle(ctx, tx);
	u32 i, k;

	if (ret)
		return ret;
	root = refs_wtx_dirty_node(tx, 0x21,
				   refs_wtx_root(tx, REFS_ROOT_ALLOC_MEDIUM));
	if (!root || root->level != 2 || root->nrows < 2)
		return -EINVAL;
	for (i = 0; !ret && i < (s->mode == SEP_LOW ? 1 : root->nrows); i++) {
		struct refs_wrow *r = &root->rows[i];

		ret = refs_pageref_parse(r->val, r->val_len, r->val_len,
					 tx->pc->v->clusters_per_page, &ref);
		in = ret ? NULL : refs_wtx_dirty_node(tx, 0x21, &ref);
		if (!in)
			return -EINVAL;
		/* its last row repeats the root's separator */
		for (k = s->mode == SEP_LOW ? in->nrows - 1 : 0;
		     !ret && k < in->nrows; k++)
			ret = sep_key(s, &in->rows[k]);
		if (!ret)
			ret = sep_key(s, r);
	}
	return ret;
}

/* Writes the separators of a volume of fill(@n) as @mode says */
static void seps_write(struct kunit *test, struct refs_dev *dev, u32 n,
		       enum sepmode mode)
{
	struct sv *s = sv_open(test, dev);

	s->mode = mode;
	s->settle = s->ops.settle;
	s->ops.settle = settle_seps;
	/* a row below every inner page changes */
	take(s, FIRST_CONT, n, PER_COMMIT, 6);
	KUNIT_ASSERT_EQ(test, sv_commit(s), 0);
	sv_close(s);
}

/* Does the strict check report separators? */
static bool reported(struct kunit *test, struct refs_dev *dev)
{
	struct refs_strict_report r = {};
	struct refs_volume *vol;
	bool hit = false;
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	for (i = 0; i < r.n; i++)
		if (r.f[i].sev == REFS_STRICT_ERR &&
		    strstr(r.f[i].text, "separators"))
			hit = true;
	refs_strict_free(&r);
	refs_volume_close(vol);
	return hit;
}

/*
 * More wrong separators than seven rounds of 64: a commit that took the next
 * 64 in each of its eight rounds had no round left without a new page
 * (-EDEADLK), and neither had any later one
 */
static void alloc_sep_many(struct kunit *test)
{
	struct refs_dev *dev = mkvol(test, 200);
	struct sv *s;

	fill(test, dev, 3000);
	seps_write(test, dev, 3000, SEP_OLD);
	KUNIT_EXPECT_TRUE(test, reported(test, dev));
	s = sv_open(test, dev);
	KUNIT_EXPECT_GT(test, s->al.sep.n, 7 * 64);
	KUNIT_EXPECT_EQ(test, sv_commit(s), 0);
	sv_close(s);
	s = sv_open(test, dev);
	KUNIT_EXPECT_EQ(test, s->al.sep.n, 0);
	sv_close(s);
	KUNIT_EXPECT_FALSE(test, reported(test, dev));
	refs_dev_put(dev);
}

/* The free clusters of table 0x20's ranges */
static u64 own_free(const struct refs_alloc *al)
{
	const struct refs_atable *t = &al->t[REFS_AT_CONTAINER];
	u64 n = 0;
	u32 i;

	for (i = 0; i < t->n; i++)
		n += t->rows[i].free;
	return n;
}

/* Little room for the pages of table 0x21: a part now, the rest later */
static void alloc_sep_room(struct kunit *test)
{
	struct refs_dev *dev = mkvol(test, 110);
	struct refs_walloc_place pl;
	u32 n, left, k, cpp;
	struct sv *s;

	fill(test, dev, 1500);
	seps_write(test, dev, 1500, SEP_OLD);
	s = sv_open(test, dev);
	cpp = s->vol->pc.v->clusters_per_page;
	left = s->al.sep.n;
	/* long runs first, then pages, until 60 pages are free */
	for (n = 256 * cpp; n >= cpp; n /= 4)
		while (own_free(&s->al) >= n + 60 * cpp &&
		       !refs_alloc_take(&s->al, REFS_WA_PAGE_ALLOC, n, &pl))
			;
	KUNIT_ASSERT_TRUE(test, own_free(&s->al) < 64 * cpp);
	for (k = 0; k < 4; k++) {
		KUNIT_EXPECT_EQ(test, s->al.sep.n, left);
		KUNIT_ASSERT_EQ(test, sv_commit(s), 0);
		KUNIT_EXPECT_LT(test, s->al.sep.n, left);
		KUNIT_EXPECT_GT(test, s->al.sep.n, 0);
		left = s->al.sep.n;
		sv_close(s);
		s = sv_open(test, dev);
	}
	sv_close(s);
	refs_dev_put(dev);
}

/* A separator of the root, above a whole inner page, that is too low */
static void alloc_sep_strict_root(struct kunit *test)
{
	struct refs_dev *dev = mkvol(test, 110);

	fill(test, dev, 1500);
	KUNIT_EXPECT_FALSE(test, reported(test, dev));
	seps_write(test, dev, 1500, SEP_LOW);
	KUNIT_EXPECT_TRUE(test, reported(test, dev));
	refs_dev_put(dev);
}

/* fsck.refs: all of them, also where one commit has room for a part only */
static void alloc_sep_fsck(struct kunit *test)
{
	struct refs_dev *dev = mkvol(test, 110);

	fill(test, dev, 1500);
	seps_write(test, dev, 1500, SEP_OLD);
	KUNIT_EXPECT_TRUE(test, reported(test, dev));
	KUNIT_EXPECT_EQ(test, refs_fsck_fix_sep(dev, NULL), 0);
	KUNIT_EXPECT_FALSE(test, reported(test, dev));
	refs_dev_put(dev);
}

static struct kunit_case refs_alloc_sep_test_cases[] = {
	KUNIT_CASE(alloc_sep_many),
	KUNIT_CASE(alloc_sep_room),
	KUNIT_CASE(alloc_sep_strict_root),
	KUNIT_CASE(alloc_sep_fsck),
	{}
};

static struct kunit_suite refs_alloc_sep_test_suite = {
	.name = "refs_alloc_sep",
	.test_cases = refs_alloc_sep_test_cases,
};

kunit_test_suite(refs_alloc_sep_test_suite);
