// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtree_lab_test.c - tree edits in a transaction on an image copy of a
 * Windows-made volume (spec 032 part E, T036 to T039 on a real image, part
 * G T044 and T045 in part). Userspace only. The image list comes from
 * REFS_LAB_LIST (tests/lab/itest-images.sh); without it every case is
 * skipped. The image is never written: the copy is an overlay of patches in
 * memory over the read-only image file, so a cut of the commit is the first
 * k writes applied to a fresh overlay.
 *
 * What runs on every "base" image of 3.4, 3.7 and 3.14 (4 KiB; 64 KiB on
 * 3.14 only, the version that accepts a commit at that size): 400 rows are
 * inserted into the root directory's table, which splits its root leaf,
 * and committed through spec 030; the reader reopens the copy, the rows
 * are there and the tree passes the F-BTREE-062 checks; then the same
 * rows are deleted again in a second commit (on 3.14 the leaves merge) and
 * the directory is what it was; every cut point of each commit gives the
 * old or the new state, never a mix; the strict checker (029) reports no
 * finding beyond those of the unchanged image, except S8: the allocator
 * tables are not written yet (spec 031 part H), so the clusters the pages
 * moved to are not marked in them. The rows inserted are file number
 * (0x40) rows with numbers no file has: the namespace layer skips them, so
 * the strict check stays comparable. The data is invented.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_obj.h"
#include "refs_wdev.h"
#include "refs_wtx.h"
#include "refs_wtree.h"
#include "tests/refs_overlay.h"
#include "tests/refs_wchk.h"

#define MAX_IMAGES	32
#define DIR		0x600
/* rows that split the root leaf: a page holds about 270 of them at 4 KiB, 1,100 at 64 KiB */
#define NROWS_4K	400
#define NROWS_64K	1500
#define MAX_PAIRS	32

struct image {
	char path[4096];
	u64 offset;
	unsigned int minor;
	u32 cluster_size;
	char dataset[32];
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16], paths[4096], data[4096];
	FILE *f;

	if (nimages >= 0)
		return nimages;
	nimages = 0;
	if (!list)
		return 0;
	f = fopen(list, "r");
	if (!f)
		return 0;
	while (nimages < MAX_IMAGES && fgets(line, sizeof(line), f)) {
		struct image *im = &images[nimages];
		unsigned long long off;
		unsigned int major, cs;

		paths[0] = 0;
		data[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s", im->path,
			   &off, ver, &cs, im->dataset, paths, data) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

/* The images a commit is tested on: 3.4, 3.7, 3.14, base; 64 KiB on 3.14 only */
static bool usable(const struct image *im)
{
	if (strcmp(im->dataset, "base"))
		return false;
	if (im->minor != 4 && im->minor != 7 && im->minor != 14)
		return false;
	return im->cluster_size == 4096 || im->minor == 14;
}

/* --- a writable device that keeps its writes as overlay patches ---------- */

static int ovw_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static int ovw_write(struct refs_dev *dev, u64 off, const void *buf, size_t len)
{
	return refs_overlay_patch(dev->priv, off, buf, len);
}

static int ovw_flush(struct refs_dev *dev)
{
	return 0;
}

static void ovw_release(struct refs_dev *dev)
{
	refs_dev_put(dev->priv);
	refs_free(dev);
}

static const struct refs_dev_ops ovw_ops = {
	.read = ovw_read,
	.write = ovw_write,
	.flush = ovw_flush,
	.release = ovw_release,
};

/* The image file as a read-only overlay (patches added later) */
static struct refs_dev *image_overlay(struct kunit *test, const struct image *im)
{
	struct refs_dev *file = NULL, *slice = NULL, *ov = NULL;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(im->path, &file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, im->offset, &slice), 0);
	KUNIT_ASSERT_EQ(test, refs_overlay_create(slice, &ov), 0);
	return ov;
}

static struct refs_dev *ovw_create(struct kunit *test, struct refs_dev *ov)
{
	struct refs_dev *d = refs_zalloc(sizeof(*d));

	KUNIT_ASSERT_NOT_NULL(test, d);
	d->ops = &ovw_ops;
	d->priv = ov;
	d->size = ov->size;
	d->writable = true;
	return d;
}

/* --- the allocator of spec 031 for the transaction ----------------------- */

static int al_settle(void *ctx, struct refs_wtx *tx)
{
	return 0;	/* the tables are not written yet (031 part H) */
}

/* --- one image under test ------------------------------------------------ */

struct lab {
	struct kunit *test;
	const struct image *im;
	struct refs_dev *ovw;
	struct refs_wdev *wd;
	struct refs_volume *vol;
	struct refs_alloc al;
	struct refs_walloc_ops ops;
	bool al_open;
	u32 nrows;
	struct refs_wtx tx;
	u64 old_clock;
};

static void lab_open(struct kunit *test, struct lab *l, const struct image *im)
{
	memset(l, 0, sizeof(*l));
	l->test = test;
	l->im = im;
	l->nrows = im->cluster_size == 4096 ? NROWS_4K : NROWS_64K;
	l->ovw = ovw_create(test, image_overlay(test, im));
	KUNIT_ASSERT_EQ(test, refs_wdev_create(l->ovw, &l->wd), 0);
}

/*
 * The volume as the device holds it now. The allocator is opened once and
 * kept: its tables are not written yet (spec 031 part H), so a second
 * transaction needs the first one's places from memory
 */
static int lab_volume(struct lab *l)
{
	int ret;

	if (l->vol)
		refs_volume_close(l->vol);
	l->vol = NULL;
	ret = refs_volume_open(&l->wd->dev, NULL, &l->vol);
	if (ret)
		return ret;
	l->old_clock = l->vol->ck.clock;
	if (l->al_open)
		return 0;
	ret = refs_alloc_open(l->vol, NULL, &l->al);
	if (ret)
		return ret;
	l->al_open = true;
	refs_alloc_walloc_ops(&l->ops);
	l->ops.settle = al_settle;
	return 0;
}

static void lab_close(struct lab *l)
{
	refs_wtx_release(&l->tx);
	refs_alloc_release(&l->al);
	if (l->vol)
		refs_volume_close(l->vol);
	refs_wdev_free(l->wd);
	refs_dev_put(l->ovw);
}

/* A fresh view of the image with the first @k writes of the recording applied */
static struct refs_volume *cut_volume(struct lab *l, u32 k, struct refs_dev **dev)
{
	struct refs_dev *ov = image_overlay(l->test, l->im);
	struct refs_volume *vol = NULL;
	u32 i;

	for (i = 0; i < k; i++) {
		const struct refs_wev *e = refs_wdev_event(l->wd, i);

		if (e->kind == REFS_WEV_WRITE)
			KUNIT_ASSERT_EQ(l->test,
					refs_overlay_patch(ov, e->off,
							   refs_wdev_data(l->wd, e),
							   e->len), 0);
	}
	*dev = ov;
	if (refs_volume_open(ov, NULL, &vol))
		return NULL;
	return vol;
}

/* --- the directory and its rows ------------------------------------------ */

static u16 link_key(u8 *k, u64 num)
{
	memset(k, 0, 16);
	refs_put_le16(k, 0x40);
	refs_put_le64(k + 8, num);
	return 16;
}

#define LINK_BASE	0x7f000000ULL
#define LINK_VAL	24

static int count_row(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

struct dir_view {
	struct refs_ns *ns;
	struct refs_object o;
	struct refs_tree t;
};

static void dir_view_open(struct kunit *test, struct refs_volume *vol,
			  struct dir_view *d)
{
	memset(d, 0, sizeof(*d));
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &d->ns), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, DIR, &d->o), 0);
	d->t.pc = &vol->pc;
	d->t.cmap = &vol->cmap;
	d->t.root = &d->o.root;
	d->t.table_id = DIR;
	d->t.cmp = refs_ns_key_cmp;
	d->t.cmp_ctx = d->ns->upcase;
}

/* Rows of the directory table by the reader; false when it cannot be read */
static bool dir_rows(struct refs_volume *vol, u32 *rows, u64 *clock)
{
	struct refs_ns *ns = NULL;
	struct refs_object o;
	struct refs_tree t = {};
	u32 n = 0;
	int ret;

	if (refs_ns_open(vol, &ns))
		return false;
	ret = refs_obj_lookup(vol, DIR, &o);
	if (!ret) {
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		t.root = &o.root;
		t.table_id = DIR;
		t.cmp = refs_ns_key_cmp;
		t.cmp_ctx = ns->upcase;
		ret = refs_tree_iter(&t, count_row, &n, NULL);
	}
	refs_ns_close(ns);
	*rows = n;
	*clock = vol->ck.clock;
	return !ret;
}

/* Rewrite a global root page unchanged: what the allocator's settle does */
static void touch_roots(struct lab *l)
{
	u32 need = refs_wckpt_required(l->vol->vbr.minor), i;

	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref old, new;

		if (!(need & REFS_WCKPT_ROOT(i)) ||
		    (l->tx.changed & REFS_WCKPT_ROOT(i)))
			continue;
		KUNIT_ASSERT_EQ(l->test, refs_wtx_global_tbl(i, &tbl), 0);
		old = *refs_wtx_root(&l->tx, i);
		KUNIT_ASSERT_EQ(l->test, refs_wtx_load(&l->tx, &tbl, &old, true, &n),
				0);
		KUNIT_ASSERT_EQ(l->test, refs_wtx_put(&l->tx, &n, &old, &new), 0);
		KUNIT_ASSERT_EQ(l->test, refs_wtx_set_root(&l->tx, i, &new), 0);
	}
}

/* One transaction: insert (or delete) the rows, commit through the core */
static void run_tx(struct lab *l, bool insert)
{
	struct kunit *test = l->test;
	struct dir_view d;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	const struct refs_wpolicy *pol;
	u32 i;

	KUNIT_ASSERT_EQ(test, lab_volume(l), 0);
	refs_wtx_release(&l->tx);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(&l->tx, &l->vol->pc, &l->vol->cmap,
					     &l->vol->sb, &l->ops, &l->al, NULL), 0);
	dir_view_open(test, l->vol, &d);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(l->vol->vbr.minor, &pol), 0);
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&wt, &d.t, pol), 0);
	KUNIT_ASSERT_EQ(test, refs_wtree_attach(&wt, &ctx, &l->tx), 0);
	wt.upcase = d.ns->upcase;
	for (i = 0; i < l->nrows; i++) {
		u8 key[16], val[LINK_VAL] = {};
		u64 num = LINK_BASE + i;

		link_key(key, num);
		refs_put_le64(val, num);
		if (insert) {
			KUNIT_ASSERT_EQ(test, refs_wtree_insert(&wt, key, 16, val,
								LINK_VAL, 0), 0);
		} else {
			int r = refs_wtree_delete(&wt, key, 16);

			if (r)
				printf("        # delete %u: %d (rows %llu pages %llu)\n", i, r,
				       (unsigned long long)wt.tree_rows,
				       (unsigned long long)wt.pages_below);
			KUNIT_ASSERT_EQ(test, r, 0);
		}
	}
	KUNIT_ASSERT_EQ(test, refs_wtree_store_obj(&wt, DIR), 0);
	touch_roots(l);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&l->tx, true), 0);
	refs_ns_close(d.ns);
}

/* The directory table after a commit: sound, counters exact, the rows as expected */
static void check_dir(struct lab *l, u32 rows, u32 *levels)
{
	struct kunit *test = l->test;
	struct dir_view d;
	struct refs_wtree wt;
	const struct refs_wpolicy *pol;
	const char *why = NULL;
	struct refs_page *pg;
	u32 n = 0, pages = 0;

	KUNIT_ASSERT_EQ(test, lab_volume(l), 0);
	dir_view_open(test, l->vol, &d);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&d.t, count_row, &n, NULL), 0);
	KUNIT_EXPECT_EQ(test, n, rows);
	KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&d.t, WCHK_WRITER, &pages, &why),
			    0, "checker: %s", why ? why : "?");
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(l->vol->vbr.minor, &pol), 0);
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&wt, &d.t, pol), 0);
	KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt), 0);
	KUNIT_EXPECT_EQ(test, wt.tree_rows, rows);
	KUNIT_ASSERT_EQ(test, refs_tree_root(&d.t, &pg), 0);
	*levels = pg->level + 1;
	refs_page_put(pg);
	refs_ns_close(d.ns);
}

/* --- the strict checker -------------------------------------------------- */

struct pairs {
	char check[MAX_PAIRS][8];
	char fact[MAX_PAIRS][16];
	u32 n;
};

static bool pair_in(const struct pairs *p, const char *check, const char *fact)
{
	u32 i;

	for (i = 0; i < p->n; i++)
		if (!strcmp(p->check[i], check) && !strcmp(p->fact[i], fact))
			return true;
	return false;
}

static bool pair_has(const struct pairs *p, const char *check)
{
	u32 i;

	for (i = 0; i < p->n; i++)
		if (!strcmp(p->check[i], check))
			return true;
	return false;
}

static void strict_pairs(struct lab *l, struct pairs *out)
{
	struct refs_strict_report r = {};
	u32 i;

	memset(out, 0, sizeof(*out));
	KUNIT_ASSERT_EQ(l->test, lab_volume(l), 0);
	KUNIT_ASSERT_EQ(l->test, refs_strict_run(l->vol, &r), 0);
	for (i = 0; i < r.n && out->n < MAX_PAIRS; i++)
		if (!pair_in(out, r.f[i].check, r.f[i].fact)) {
			snprintf(out->check[out->n], sizeof(out->check[0]), "%s",
				 r.f[i].check);
			snprintf(out->fact[out->n], sizeof(out->fact[0]), "%s",
				 r.f[i].fact);
			out->n++;
		}
	refs_strict_free(&r);
}

static void expect_no_new(struct lab *l, const struct pairs *base,
			  const struct pairs *cur)
{
	u32 i;

	for (i = 0; i < cur->n; i++) {
		/* the allocator tables are written by spec 031 part H */
		if (!strcmp(cur->check[i], "S8"))
			continue;
		if (!pair_in(base, cur->check[i], cur->fact[i]))
			printf("        # new finding %s %s\n", cur->check[i],
			       cur->fact[i]);
		KUNIT_EXPECT_TRUE(l->test, pair_in(base, cur->check[i],
						   cur->fact[i]));
	}
}

/* --- the cuts ------------------------------------------------------------ */

enum { ST_OLD, ST_NEW, ST_BAD };

static u32 last_write(struct lab *l, u32 n)
{
	while (n--)
		if (refs_wdev_event(l->wd, n)->kind == REFS_WEV_WRITE)
			return n;
	return 0;
}

/* Every cut of events [from, n): the old or the new state, new once the checkpoint is in */
static void cut_loop(struct lab *l, u32 from, u32 n, u32 rows_old, u32 rows_new,
		     u64 clock_old)
{
	u32 ck = last_write(l, n), k;

	for (k = from; k <= n; k++) {
		struct refs_dev *dev = NULL;
		struct refs_volume *vol = cut_volume(l, k, &dev);
		u32 rows = 0;
		u64 clock = 0;
		int st = ST_BAD;

		if (vol && dir_rows(vol, &rows, &clock)) {
			if (clock == clock_old && rows == rows_old)
				st = ST_OLD;
			else if (clock > clock_old && rows == rows_new)
				st = ST_NEW;
		}
		if (vol)
			refs_volume_close(vol);
		refs_dev_put(dev);
		KUNIT_EXPECT_EQ_MSG(l->test, st, k > ck ? ST_NEW : ST_OLD,
				    "cut %u of %u (checkpoint write %u)", k, n, ck);
	}
}

static void lab_tx_edit(struct kunit *test)
{
	unsigned int done = 0;
	int i;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (i = 0; i < nimages; i++) {
		struct lab *l;
		struct pairs base, cur;
		u32 rows0 = 0, ev1, ev2, levels = 0;
		u64 clock0 = 0, clock1;
		int ret;

		if (!usable(&images[i]))
			continue;
		l = calloc(1, sizeof(*l));
		KUNIT_ASSERT_NOT_NULL(test, l);
		lab_open(test, l, &images[i]);
		ret = lab_volume(l);
		/* a capture that was not shut down cleanly: refused as it should be */
		if (ret == -REFS_EFSCORRUPTED || (l->vol && l->vol->ck.unclean)) {
			lab_close(l);
			free(l);
			continue;
		}
		KUNIT_ASSERT_EQ(test, ret, 0);
		KUNIT_ASSERT_TRUE(test, dir_rows(l->vol, &rows0, &clock0));
		strict_pairs(l, &base);
		/* the insert: a split of the root leaf, committed */
		run_tx(l, true);
		ev1 = refs_wdev_nevents(l->wd);
		check_dir(l, rows0 + l->nrows, &levels);
		KUNIT_EXPECT_EQ(test, levels, 2);
		clock1 = l->vol->ck.clock;
		KUNIT_EXPECT_GT(test, clock1, clock0);
		strict_pairs(l, &cur);
		expect_no_new(l, &base, &cur);
		/* the delete: the leaves merge on 3.14, the directory is as it was */
		run_tx(l, false);
		ev2 = refs_wdev_nevents(l->wd);
		check_dir(l, rows0, &levels);
		strict_pairs(l, &cur);
		expect_no_new(l, &base, &cur);
		/* every cut of both commits */
		cut_loop(l, 0, ev1, rows0, rows0 + l->nrows, clock0);
		cut_loop(l, ev1, ev2, rows0 + l->nrows, rows0, clock1);
		printf("        # 3.%u %u: %u rows + %u, %u + %u events, %u strict pairs, S8 %s\n",
		       images[i].minor, images[i].cluster_size, rows0, l->nrows, ev1,
		       ev2 - ev1, cur.n, pair_has(&cur, "S8") ? "reported" : "none");
		lab_close(l);
		free(l);
		done++;
	}
	if (!done)
		kunit_skip(test, "no usable image in the list");
}

static struct kunit_case refs_wtree_lab_test_cases[] = {
	KUNIT_CASE(lab_tx_edit),
	{}
};

static struct kunit_suite refs_wtree_lab_test_suite = {
	.name = "refs_wtree_lab",
	.test_cases = refs_wtree_lab_test_cases,
};

kunit_test_suite(refs_wtree_lab_test_suite);
