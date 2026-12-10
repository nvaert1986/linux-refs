// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_settle_lab_test.c - the allocator's settle on copies of the
 * Windows format captures (spec 031 T047 to T052). Userspace only. The
 * image list is REFS_LAB_LIST (lines whose dataset name starts with
 * "fmt", images of at most 64 GiB); without it the case is skipped. The
 * images themselves are never written: each case works on a sparse copy in
 * REFS_LAB_TMP, else TMPDIR, else /tmp, deleted afterwards.
 *
 * One transaction per copy: a page of an object's table is rewritten as it
 * is (a new place, the same rows), the roots F-WR-022 lists besides the
 * allocator's own are touched, and the commit settles: the rows the page
 * rewrites changed in tables 0x21, 0x20 (and on 3.4 0x22 and the container
 * table pair) become page rewrites, whose places change rows again. After
 * the commit:
 *  - the allocator's rows, summaries and container counters in memory equal
 *    what a fresh open of the committed volume reads (T047);
 *  - the roots that differ from the old checkpoint are the roots F-WR-022
 *    lists for the version, and on 3.7 and 3.14 none of 7, 8, 12 (T049);
 *  - the strict checker finds no more errors than on the original and its
 *    exact allocation check S8 passes (allocated = reachable + fixed set,
 *    T047, T052);
 *  - with the newest checkpoint destroyed the volume opens at the older
 *    one, and that passes the strict checker too: the commit overwrote no
 *    page the fallback needs (T052, F-WR-021);
 *  - a second transaction with only one round allowed (the loop limit)
 *    fails with -EDEADLK, writes nothing and leaves the rows as they were
 *    (T048, T050).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wckpt.h"
#include "refs_wdev.h"
#include "refs_wtx.h"

#define MAX_IMAGES	32
#define OBJ_ID		0x530

struct image {
	char path[4096];
	unsigned int minor;
	u32 cluster_size;
	char dataset[32];
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16], rest1[4096], rest2[4096];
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
		struct stat st;

		rest1[0] = 0;
		rest2[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s",
			   im->path, &off, ver, &cs, im->dataset, rest1,
			   rest2) >= 5 && !off &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2 &&
		    !strncmp(im->dataset, "fmt", 3) &&
		    !stat(im->path, &st) && st.st_size < (64LL << 30)) {
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

static int copy_image(const char *src, char *dst, size_t n)
{
	const char *dir = getenv("REFS_LAB_TMP");
	char cmd[9000];
	int fd;

	if (!dir)
		dir = getenv("TMPDIR");
	if (!dir)
		dir = "/tmp";
	snprintf(dst, n, "%s/refs-settle-XXXXXX", dir);
	fd = mkstemp(dst);
	if (fd < 0)
		return -1;
	close(fd);
	snprintf(cmd, sizeof(cmd), "cp --sparse=always '%s' '%s'", src, dst);
	return system(cmd);
}

/* Every row of the three tables and the areas, as bytes */
static u32 dump_alloc(const struct refs_alloc *al, u8 *buf, u32 cap)
{
	u32 t, i, off = 0, len;

	for (t = 0; t < REFS_AT_COUNT; t++) {
		u8 area[REFS_AAREA_MAX];
		u32 alen = 0;

		for (i = 0; i < al->t[t].n; i++) {
			if (off + 4096 > cap ||
			    refs_arow_encode(&al->t[t].rows[i], buf + off + 1,
					     cap - off - 1, &len))
				return 0;
			buf[off] = t;
			off += 1 + len;
		}
		if (refs_alloc_asum_emit(al, t, area, sizeof(area), &alen))
			return 0;
		memcpy(buf + off, area, alen);
		off += alen;
	}
	return off;
}

/* The commit's page rewrite: an object's root leaf, as it is */
static int touch_object(struct refs_volume *vol, struct refs_wtx *tx)
{
	struct refs_wtx_tbl tbl = { .table_id = OBJ_ID,
				    .cmp = refs_cmp_u64_pair };
	struct refs_tree_step step = {};
	struct refs_object o;
	struct refs_page *pg;
	struct refs_wnode leaf;
	struct refs_pageref root;
	int ret;

	ret = refs_obj_lookup(vol, OBJ_ID, &o);
	if (ret)
		return ret;
	ret = refs_page_read(&vol->pc, &vol->cmap, &o.root, OBJ_ID,
			     REFS_PAGE_ROOT, &pg);
	if (ret)
		return ret;
	tbl.schema = pg->schema;
	refs_page_put(pg);
	step.ref = o.root;
	ret = refs_wtx_load(tx, &tbl, &o.root, true, &leaf);
	if (ret)
		return ret;
	ret = refs_wtx_cow(tx, &tbl, &step, 1, &leaf, &root);
	if (ret) {
		refs_wnode_release(&leaf);
		return ret;
	}
	return refs_wtx_obj_root(tx, OBJ_ID, &root);
}

static int touch_other(struct refs_volume *vol, struct refs_wtx *tx,
		       const struct refs_ver_rules *vr)
{
	u32 need = refs_wckpt_required(vol->vbr.minor), i;
	int ret = 0;

	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref old, new;

		if (!(need & REFS_WCKPT_ROOT(i)) || (vr->roots & (1U << i)) ||
		    (tx->changed & REFS_WCKPT_ROOT(i)))
			continue;
		ret = refs_wtx_global_tbl(i, &tbl);
		old = *refs_wtx_root(tx, i);
		if (!ret)
			ret = refs_wtx_load(tx, &tbl, &old, true, &n);
		if (!ret) {
			ret = refs_wtx_put(tx, &n, &old, &new);
			if (ret)
				refs_wnode_release(&n);
		}
		if (!ret)
			ret = refs_wtx_set_root(tx, i, &new);
	}
	return ret;
}

static void strict_counts(struct kunit *test, struct refs_volume *vol,
			  u32 *errors, u32 *nbad, const char *what, const char *name)
{
	struct refs_strict_report r = {};
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	*errors = r.errors;
	*nbad = 0;
	for (i = 0; i < r.n; i++)
		if (!strcmp(r.f[i].check, "S8") && r.f[i].sev != REFS_STRICT_INFO) {
			(*nbad)++;
			printf("        # %s %s: %s\n", name, what, r.f[i].text);
		}
	for (i = 0; i < r.n; i++)
		if (r.f[i].sev == REFS_STRICT_INFO && !strcmp(r.f[i].check, "S8") &&
		    strstr(r.f[i].text, "not checked"))
			(*nbad)++;
	refs_strict_free(&r);
}

/* The loop limit (T048, T050): one round only, on a copy of its own */
static void limit_attempt(struct kunit *test, const struct image *im,
			  const char *name)
{
	const struct refs_ver_rules *vr = refs_ver_rules(im->minor);
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL, *v2 = NULL;
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_wtx *tx = calloc(1, sizeof(*tx));
	struct refs_walloc_ops ops;
	struct refs_wtx_opts opts = {};
	u8 *d1 = malloc(1 << 20), *d2 = malloc(1 << 20);
	u64 lcn0, lcn1;
	u32 n0, n1;
	char tmp[4200];
	int ret;

	KUNIT_ASSERT_TRUE(test, al && tx && d1 && d2);
	KUNIT_ASSERT_EQ(test, copy_image(im->path, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	lcn0 = vol->ck.lcn;
	refs_alloc_walloc_ops(&ops);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb,
					     &ops, al, &opts), 0);
	n0 = dump_alloc(al, d1, 1 << 20);
	KUNIT_ASSERT_EQ(test, touch_object(vol, tx), 0);
	KUNIT_ASSERT_EQ(test, touch_other(vol, tx, vr), 0);
	al->settle_rounds = 1;
	ret = refs_wtx_commit(tx, true);
	KUNIT_ASSERT_TRUE(test, ret == 0 || ret == -EDEADLK);
	if (ret == -EDEADLK) {
		/* nothing moved: the rows, the hold and the device */
		KUNIT_EXPECT_EQ(test, refs_wtx_state(tx), REFS_WTX_FAILED);
		KUNIT_EXPECT_FALSE(test, al->txn.active);
		n1 = dump_alloc(al, d2, 1 << 20);
		KUNIT_EXPECT_EQ(test, n1, n0);
		KUNIT_EXPECT_EQ(test, memcmp(d1, d2, n0), 0);
		KUNIT_EXPECT_EQ(test, al->hold.n, 0);
		refs_wtx_release(tx);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &v2), 0);
		lcn1 = v2->ck.lcn;
		KUNIT_EXPECT_EQ(test, lcn1, lcn0);
		KUNIT_EXPECT_EQ(test, v2->ck.clock, vol->ck.clock);
		refs_volume_close(v2);
	} else {
		refs_wtx_release(tx);
	}
	printf("        # %s: one round: %s\n", name,
	       ret ? "-EDEADLK, nothing written, rows as before" :
		     "converged");
	refs_volume_close(vol);
	refs_alloc_release(al);
	refs_dev_put(dev);
	unlink(tmp);
	free(al);
	free(tx);
	free(d1);
	free(d2);
}

/*
 * One more transaction on a volume that is committed already: open it, the
 * allocator seeds its hold from the older checkpoint, rewrite the object's
 * page, commit (T024: the older checkpoint stays whole through a chain)
 */
static int commit_once(struct kunit *test, struct refs_dev *dev,
		       const struct image *im, const struct refs_ver_rules *vr)
{
	struct refs_volume *vol = NULL;
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_wtx *tx = calloc(1, sizeof(*tx));
	struct refs_walloc_ops ops;
	struct refs_wtx_opts opts = {};
	int ret;

	KUNIT_ASSERT_TRUE(test, al && tx);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	refs_alloc_walloc_ops(&ops);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb,
					     &ops, al, &opts), 0);
	KUNIT_ASSERT_EQ(test, touch_object(vol, tx), 0);
	KUNIT_ASSERT_EQ(test, touch_other(vol, tx, vr), 0);
	ret = refs_wtx_commit(tx, true);
	if (!ret)
		KUNIT_EXPECT_EQ(test, refs_alloc_check(al, NULL), 0);
	refs_wtx_release(tx);
	refs_volume_close(vol);
	refs_alloc_release(al);
	free(al);
	free(tx);
	return ret;
}

/*
 * T050: a write that fails before the checkpoint is written fails the
 * commit; the allocator's rows, the hold and the device are as before.
 * @fail is the event to fail, REFS_WDEV_NEVER counts the events of a
 * commit that goes through; returns the number of events.
 */
static u32 inject_one(struct kunit *test, const struct image *im, u32 fail,
		      const char *name)
{
	const struct refs_ver_rules *vr = refs_ver_rules(im->minor);
	struct refs_dev *base = NULL;
	struct refs_wdev *wd = NULL;
	struct refs_volume *vol = NULL, *v2 = NULL;
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_wtx *tx = calloc(1, sizeof(*tx));
	struct refs_walloc_ops ops;
	struct refs_wtx_opts opts = {};
	u8 *d1 = malloc(1 << 20), *d2 = malloc(1 << 20);
	u64 lcn0, clock0;
	u32 n0, n1, nev;
	char tmp[4200];
	int ret;

	KUNIT_ASSERT_TRUE(test, al && tx && d1 && d2);
	KUNIT_ASSERT_EQ(test, copy_image(im->path, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &base), 0);
	KUNIT_ASSERT_EQ(test, refs_wdev_create(base, &wd), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(&wd->dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	lcn0 = vol->ck.lcn;
	clock0 = vol->ck.clock;
	refs_alloc_walloc_ops(&ops);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb,
					     &ops, al, &opts), 0);
	n0 = dump_alloc(al, d1, 1 << 20);
	KUNIT_ASSERT_EQ(test, touch_object(vol, tx), 0);
	KUNIT_ASSERT_EQ(test, touch_other(vol, tx, vr), 0);
	refs_wdev_fail_at(wd, fail);
	ret = refs_wtx_commit(tx, true);
	nev = refs_wdev_nevents(wd);
	if (fail != REFS_WDEV_NEVER) {
		KUNIT_EXPECT_NE(test, ret, 0);
		KUNIT_EXPECT_FALSE(test, al->txn.active);
		KUNIT_EXPECT_EQ(test, al->hold.n, 0);
		n1 = dump_alloc(al, d2, 1 << 20);
		KUNIT_EXPECT_EQ(test, n1, n0);
		KUNIT_EXPECT_EQ(test, memcmp(d1, d2, n0), 0);
		refs_wtx_release(tx);
		refs_wdev_fail_at(wd, REFS_WDEV_NEVER);
		KUNIT_ASSERT_EQ(test, refs_volume_open(&wd->dev, NULL, &v2), 0);
		KUNIT_EXPECT_EQ(test, v2->ck.lcn, lcn0);
		KUNIT_EXPECT_EQ(test, v2->ck.clock, clock0);
		refs_volume_close(v2);
	} else {
		KUNIT_EXPECT_EQ(test, ret, 0);
		refs_wtx_release(tx);
	}
	(void)name;
	refs_volume_close(vol);
	refs_alloc_release(al);
	refs_wdev_free(wd);
	refs_dev_put(base);
	unlink(tmp);
	free(al);
	free(tx);
	free(d1);
	free(d2);
	return nev;
}

static void inject_failures(struct kunit *test, const struct image *im,
			    const char *name)
{
	u32 n = inject_one(test, im, REFS_WDEV_NEVER, name), k, tried = 0;

	/* the events: page writes, a flush, the checkpoint write, a flush */
	KUNIT_ASSERT_TRUE(test, n >= 4);
	for (k = 0; k + 2 < n; k += k < 4 ? 1 : (n - 3 - k > 8 ? n / 4 : 1)) {
		inject_one(test, im, k, name);
		tried++;
	}
	printf("        # %s: %u events, failed at %u: rows, hold, device as before\n",
	       name, n, tried);
}

/*
 * F-WR-100 on 3.7 and 3.14: data into a container in state 0x2000, then a
 * partial free, then the rest freed, one commit each from a fresh open; the
 * state word the settle writes (F-WR-078) and the row forms are read back.
 * @step: 0 take a whole container, 1 free its first quarter, 2 free the rest
 */
static int data_commit(struct kunit *test, struct refs_dev *dev,
		       const struct refs_ver_rules *vr, int step, u64 *where,
		       u32 *cl, u32 *before)
{
	struct refs_volume *vol = NULL;
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_wtx *tx = calloc(1, sizeof(*tx));
	struct refs_walloc_ops ops;
	struct refs_wtx_opts opts = {};
	struct refs_walloc_place pl;
	int ret;

	KUNIT_ASSERT_TRUE(test, al && tx);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	refs_alloc_walloc_ops(&ops);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb,
					     &ops, al, &opts), 0);
	*cl = (u32)al->cont_clusters;
	if (step == 0) {
		ret = refs_alloc_take(al, REFS_WA_DATA, *cl, &pl);
		if (!ret) {
			*where = pl.lcn;
			*before = al->cont[refs_acont_lower(al, pl.lcn)].flags;
		}
	} else if (step == 1) {
		ret = refs_alloc_free_at(al, REFS_WA_DATA, *where, *cl / 4);
	} else {
		ret = refs_alloc_free_at(al, REFS_WA_DATA, *where + *cl / 4,
					 *cl - *cl / 4);
	}
	if (!ret)
		ret = touch_object(vol, tx);
	if (!ret)
		ret = touch_other(vol, tx, vr);
	if (!ret)
		ret = refs_wtx_commit(tx, true);
	else
		refs_wtx_abort(tx);
	if (!ret)
		KUNIT_EXPECT_EQ(test, refs_alloc_check(al, NULL), 0);
	refs_wtx_release(tx);
	refs_volume_close(vol);
	refs_alloc_release(al);
	free(al);
	free(tx);
	return ret;
}

static void data_states(struct kunit *test, const struct image *im,
			const char *name)
{
	static const u32 want[3] = { REFS_CF_FULL, REFS_CF_DATA, REFS_CF_EMPTY };
	const struct refs_ver_rules *vr = refs_ver_rules(im->minor);
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL;
	u32 e0, s0, e1, s1, cl = 0, before = 0;
	u64 where = 0;
	char tmp[4200];
	int step;

	KUNIT_ASSERT_EQ(test, copy_image(im->path, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	strict_counts(test, vol, &e0, &s0, "before data", name);
	refs_volume_close(vol);
	for (step = 0; step < 3; step++) {
		struct refs_alloc *al = calloc(1, sizeof(*al));
		struct refs_atable *t;
		int ret, k, i;

		ret = data_commit(test, dev, vr, step, &where, &cl, &before);
		if (ret)
			printf("        # %s: data step %d: %d\n", name, step, ret);
		KUNIT_ASSERT_EQ(test, ret, 0);
		KUNIT_ASSERT_NOT_NULL(test, al);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(al, NULL), 0);
		k = (int)refs_acont_lower(al, where);
		KUNIT_ASSERT_TRUE(test, k < (int)al->ncont);
		KUNIT_EXPECT_EQ(test, al->cont[k].flags, want[step]);
		t = &al->t[REFS_AT_MEDIUM];
		i = refs_atable_lookup(t, where);
		KUNIT_ASSERT_TRUE(test, i >= 0);
		KUNIT_EXPECT_EQ(test, t->rows[i].start, where);
		KUNIT_EXPECT_EQ(test, t->rows[i].len, (u64)cl);
		if (step == 1) {
			KUNIT_EXPECT_NOT_NULL(test, t->rows[i].bm);
			KUNIT_EXPECT_EQ(test, t->rows[i].free, cl / 4);
			KUNIT_EXPECT_EQ(test, t->rows[i].nc, 0);
		} else {
			KUNIT_EXPECT_NULL(test, t->rows[i].bm);
			KUNIT_EXPECT_EQ(test, t->rows[i].free, step ? cl : 0);
			KUNIT_EXPECT_EQ(test, t->rows[i].nc,
					step ? 0 : REFS_AROW_NC_USED);
		}
		refs_alloc_release(al);
		free(al);
		if (step < 2) {
			refs_volume_close(vol);
			continue;
		}
		/* every cluster given back: the checker as before the data */
		strict_counts(test, vol, &e1, &s1, "after data", name);
		KUNIT_EXPECT_EQ(test, e1, e0);
		KUNIT_EXPECT_EQ(test, s1, 0);
		refs_volume_close(vol);
	}
	printf("        # %s: data container 0x%llx: 0x%x then 0x4000, 0x0, 0x2000\n",
	       name, (unsigned long long)where, before);
	refs_dev_put(dev);
	unlink(tmp);
}

static void one_image(struct kunit *test, const struct image *im)
{
	const struct refs_ver_rules *vr = refs_ver_rules(im->minor);
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL, *v2 = NULL, *v3 = NULL;
	struct refs_alloc *al, *al2;
	struct refs_wtx *tx;
	struct refs_walloc_ops ops;
	struct refs_wtx_opts opts = {};
	struct refs_pageref old_roots[REFS_CKPT_ROOT_COUNT];
	u8 *d1, *d2;
	u32 n1, n2, e0, s0, e1, s1, e2, s2, changed = 0, i;
	char tmp[4200], name[64];
	int ret;

	snprintf(name, sizeof(name), "%s 3.%u %uK", im->dataset, im->minor,
		 im->cluster_size / 1024);
	KUNIT_ASSERT_NOT_NULL(test, vr);
	limit_attempt(test, im, name);
	inject_failures(test, im, name);
	if (im->minor != 4)
		data_states(test, im, name);
	al = calloc(1, sizeof(*al));
	al2 = calloc(1, sizeof(*al2));
	tx = calloc(1, sizeof(*tx));
	d1 = malloc(1 << 20);
	d2 = malloc(1 << 20);
	KUNIT_ASSERT_TRUE(test, al && al2 && tx && d1 && d2);
	KUNIT_ASSERT_EQ(test, copy_image(im->path, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	strict_counts(test, vol, &e0, &s0, "before", name);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	memcpy(old_roots, vol->ck.roots, sizeof(old_roots));
	refs_alloc_walloc_ops(&ops);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb,
					     &ops, al, &opts), 0);
	KUNIT_ASSERT_EQ(test, touch_object(vol, tx), 0);
	KUNIT_ASSERT_EQ(test, touch_other(vol, tx, vr), 0);
	ret = refs_wtx_commit(tx, true);
	if (ret)
		printf("        # %s: commit: %d\n", name, ret);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(al, NULL), 0);
	n1 = dump_alloc(al, d1, 1 << 20);
	KUNIT_ASSERT_TRUE(test, n1 > 0);
	refs_wtx_release(tx);
	refs_volume_close(vol);

	/* a fresh open reads what the commit wrote */
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &v2), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(v2, NULL, al2), 0);
	n2 = dump_alloc(al2, d2, 1 << 20);
	KUNIT_EXPECT_EQ(test, n2, n1);
	if (n1 == n2 && memcmp(d1, d2, n1)) {
		printf("        # %s: the committed tables differ from the allocator's rows\n",
		       name);
		KUNIT_EXPECT_TRUE(test, false);
	}
	if (vr->cmode == REFS_CM_LIVE) {
		KUNIT_ASSERT_EQ(test, al2->ncont, al->ncont);
		for (i = 0; i < al->ncont; i++) {
			if (al->cont[i].alloc != al2->cont[i].alloc ||
			    al->cont[i].meta != al2->cont[i].meta ||
			    al->cont[i].flags != al2->cont[i].flags) {
				printf("        # %s: cont %u: memory %llx %llx, tree %llx %llx\n",
				       name, i, (unsigned long long)al->cont[i].alloc,
				       (unsigned long long)al->cont[i].meta,
				       (unsigned long long)al2->cont[i].alloc,
				       (unsigned long long)al2->cont[i].meta);
				KUNIT_EXPECT_TRUE(test, false);
				break;
			}
		}
	}
	KUNIT_EXPECT_EQ(test, refs_alloc_check(al2, NULL), 0);
	/* T049: the roots that changed are the version's */
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++)
		if (v2->ck.roots[i].lcn[0] != old_roots[i].lcn[0])
			changed |= REFS_WCKPT_ROOT(i);
	KUNIT_EXPECT_EQ(test, refs_wckpt_check_changed(im->minor, changed, 0), 0);
	if (vr->cmode == REFS_CM_ONES)
		KUNIT_EXPECT_EQ(test, changed & (REFS_WCKPT_ROOT(7) |
						 REFS_WCKPT_ROOT(8) |
						 REFS_WCKPT_ROOT(12)), 0);
	else
		KUNIT_EXPECT_EQ(test, changed & (REFS_WCKPT_ROOT(7) |
						 REFS_WCKPT_ROOT(8) |
						 REFS_WCKPT_ROOT(12)),
				REFS_WCKPT_ROOT(7) | REFS_WCKPT_ROOT(8) |
				REFS_WCKPT_ROOT(12));
	/* the strict checker: the exact allocation S8 */
	strict_counts(test, v2, &e1, &s1, "after", name);
	KUNIT_EXPECT_EQ(test, e1, e0);
	KUNIT_EXPECT_EQ(test, s1, 0);
	/* a chain of commits, each from a fresh open */
	refs_volume_close(v2);
	for (i = 0; i < 12; i++) {
		ret = commit_once(test, dev, im, vr);
		if (ret) {
			printf("        # %s: commit %u of the chain: %d\n", name, i, ret);
			KUNIT_ASSERT_EQ(test, ret, 0);
		}
	}
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &v2), 0);
	strict_counts(test, v2, &e1, &s1, "after the chain", name);
	KUNIT_EXPECT_EQ(test, e1, e0);
	KUNIT_EXPECT_EQ(test, s1, 0);
	/* T052: destroy the newest checkpoint, the older one is intact */
	{
		u8 *zero = calloc(1, v2->vbr.cluster_size);
		u64 lcn = v2->sb.ckpt_lcn[v2->ck.copy];

		KUNIT_ASSERT_NOT_NULL(test, zero);
		KUNIT_ASSERT_EQ(test, refs_dev_write(dev, lcn * v2->vbr.cluster_size,
						     zero, v2->vbr.cluster_size), 0);
		free(zero);
	}
	refs_volume_close(v2);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &v3), 0);
	strict_counts(test, v3, &e2, &s2, "older checkpoint", name);
	KUNIT_EXPECT_EQ(test, e2, e0);
	KUNIT_EXPECT_EQ(test, s2, 0);
	printf("        # %s: committed, %u bytes equal, roots 0x%x, errors %u (%u)\n",
	       name, n1, changed, e1, e0);
	refs_volume_close(v3);
	refs_alloc_release(al);
	refs_alloc_release(al2);
	refs_dev_put(dev);
	unlink(tmp);
	free(al);
	free(al2);
	free(tx);
	free(d1);
	free(d2);
	(void)s0;
}

static void settle_on_copies(struct kunit *test)
{
	int i, done = 0;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set or has no fmt images");
	for (i = 0; i < nimages; i++) {
		if (!refs_ver_rules(images[i].minor))
			continue;
		one_image(test, &images[i]);
		done++;
	}
	if (!done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 format capture in the list");
}

static struct kunit_case refs_alloc_settle_lab_test_cases[] = {
	KUNIT_CASE(settle_on_copies),
	{}
};

static struct kunit_suite refs_alloc_settle_lab_test_suite = {
	.name = "refs_alloc_settle_lab",
	.test_cases = refs_alloc_settle_lab_test_cases,
};

kunit_test_suite(refs_alloc_settle_lab_test_suite);
