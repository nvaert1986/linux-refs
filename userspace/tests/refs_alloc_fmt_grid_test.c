// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_fmt_grid_test.c - format mode of the allocator against the
 * Windows format captures (spec 031 T044, SC-001). Userspace only. The
 * image list comes from REFS_LAB_LIST (lines of the lab list whose dataset
 * name starts with "fmt": the step00 captures of the format grid, 3.4, 3.7
 * and 3.14, 4 and 64 KiB, 1 to 40 GiB); without it the cases are skipped.
 * The images are only read and only serve as expected values: the layout
 * that goes into refs_alloc_format() is read from the capture's own
 * superblock, log row, container rows and tables 0x20 and 0x22, as mkfs
 * (spec 040) will compute it; everything the allocator makes of it (the
 * three tables, summaries, zones, container rows) is compared with the
 * capture.
 *
 * Two runs per image. The pages the capture's trees occupy are taken
 * again, once at the capture's own places (take_at): every row, every
 * summary byte and every container counter must then equal the capture's,
 * the +0x16 of 3.4 rows (a hint, H) excepted. Then at first-fit places: the
 * rows without bitmap, the summaries and the sums of the container counters
 * must still be equal; only which page sits where in the bitmap rows may
 * differ (F-WR-079: page places are free).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wpage.h"
#include "refs_wtx.h"

#define MAX_IMAGES	32
#define MAX_PAGES	4096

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

		rest1[0] = 0;
		rest2[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s",
			   im->path, &off, ver, &cs, im->dataset, rest1,
			   rest2) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2 &&
		    !strncmp(im->dataset, "fmt", 3)) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

/* A page of the capture's trees: where it is and what it is for */
struct page {
	u64 lcn;
	u64 tid;
};

struct pages {
	struct page p[MAX_PAGES];
	u32 n;
	u32 cpp;
};

static void seen(void *ctx, const u64 *lcns, u32 n, const struct refs_page *pg)
{
	struct pages *ps = ctx;
	u32 i;

	for (i = 0; i < ps->n; i++)
		if (ps->p[i].lcn == lcns[0])
			return;
	if (ps->n >= MAX_PAGES)
		return;
	ps->cpp = n;
	ps->p[ps->n].lcn = lcns[0];
	ps->p[ps->n].tid = pg->table_id;
	ps->n++;
}

static int walk_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

struct ow {
	struct refs_volume *vol;
};

static int walk_obj(void *ctx, const struct refs_object *ob)
{
	struct ow *o = ctx;
	struct refs_tree t = { .pc = &o->vol->pc, .cmap = &o->vol->cmap,
			       .root = &ob->root, .table_id = ob->id };

	return refs_tree_iter(&t, walk_none, NULL, NULL);
}

/* Every page of every global table and every object's table */
static int collect_pages(struct refs_volume *vol, struct pages *ps)
{
	struct ow o = { vol };
	struct refs_tree t;
	u32 i;
	int ret = 0;

	memset(ps, 0, sizeof(*ps));
	vol->pc.seen = seen;
	vol->pc.seen_ctx = ps;
	for (i = 0; i < vol->ck.nroots && ret >= 0; i++) {
		const struct refs_global_root *g = &vol->ck.groots[i];

		memset(&t, 0, sizeof(t));
		t.pc = &vol->pc;
		t.cmap = g->real ? NULL : &vol->cmap;
		t.root = &vol->ck.roots[i];
		t.table_id = g->table_id;
		ret = refs_tree_iter(&t, walk_none, NULL, NULL);
	}
	if (ret >= 0)
		ret = refs_obj_iter(vol, walk_obj, &o);
	vol->pc.seen = NULL;
	return ret < 0 ? ret : 0;
}

/* The layout mkfs would compute for this capture, read from the capture */
struct lay {
	struct refs_alloc_layout l;
	u64 cid[1024];
	u8 cls[1024];
};

static int make_layout(const struct image *im, struct refs_volume *vol,
		       const struct refs_alloc *win, struct lay *ly)
{
	struct refs_alloc_layout *l = &ly->l;
	struct stat st;
	u32 i;

	memset(ly, 0, sizeof(*ly));
	if (win->ncont > 1024 || stat(im->path, &st))
		return -EINVAL;
	l->minor = win->minor;
	l->cluster_size = vol->vbr.cluster_size;
	l->clusters = win->clusters;
	l->part_clusters = (st.st_size - im->offset) / l->cluster_size;
	l->cont_clusters = win->cont_clusters;
	l->ckpt[0] = vol->sb.ckpt_lcn[0];
	l->ckpt[1] = vol->sb.ckpt_lcn[1];
	l->log_start = win->fixed.log_start;
	l->log_end = win->fixed.log_end;
	l->ctl[0] = win->fixed.part[REFS_FP_CTL0].start;
	l->ctl[1] = win->fixed.part[REFS_FP_CTL1].start;
	for (i = 0; i < win->t[REFS_AT_CONTAINER].n; i++) {
		if (win->t[REFS_AT_CONTAINER].rows[i].len != l->cont_clusters ||
		    l->nr20 >= REFS_ALAY_R20_MAX)
			return -EINVAL;
		l->r20[l->nr20++] = win->t[REFS_AT_CONTAINER].rows[i].start;
	}
	for (i = 0; i < win->t[REFS_AT_SMALL].n; i++) {
		const struct refs_arow *r = &win->t[REFS_AT_SMALL].rows[i];

		if (r->len == l->cont_clusters)
			l->r22 = r->start;
		else if (r->start == REFS_FIXED_LOW)
			l->area24_live = refs_arow_set_bits(r) != 0;
	}
	l->ncont = win->ncont;
	for (i = 0; i < win->ncont; i++) {
		ly->cid[i] = win->cont[i].id;
		ly->cls[i] = refs_alloc_class(win, &win->cont[i]);
	}
	l->cid = ly->cid;
	l->cls = ly->cls;
	return 0;
}

/*
 * What a page is for, by the container it lies in: Windows keeps pages of
 * some other tables (the block reference count table, F-WR-019) in the
 * ranges of table 0x20 too, so the table of the page does not tell
 */
static enum refs_walloc_kind kind_at(const struct refs_alloc *win, u64 lcn)
{
	const struct refs_acont *c = &win->cont[lcn / win->cont_clusters];

	switch (refs_alloc_class(win, c)) {
	case REFS_ACLS_OWN20:
		return REFS_WA_PAGE_ALLOC;
	case REFS_ACLS_OWN22:
		return REFS_WA_PAGE_CONT;
	default:
		return REFS_WA_PAGE;
	}
}

/* Take every page of the capture again: at its own place or first fit */
static int take_pages(struct refs_alloc *al, const struct refs_alloc *win,
		      const struct pages *ps,
		      const struct refs_alloc_layout *l, bool same, u64 *got,
		      u32 *ngot)
{
	u32 i;
	int ret;

	*ngot = 0;
	for (i = 0; i < ps->n; i++) {
		const struct page *p = &ps->p[i];
		enum refs_walloc_kind kind = kind_at(win, p->lcn);
		struct refs_walloc_place pl;

		/* the live pages in the 0x22 row at 0x24 are marked already */
		if (l->area24_live && p->lcn >= REFS_FIXED_LOW &&
		    p->lcn < REFS_FIXED_LOW + 3 * ps->cpp)
			continue;
		if (same) {
			ret = refs_alloc_take_at(al, kind, p->lcn, ps->cpp, &pl);
			/*
			 * Windows put pages into a container in the state of
			 * a data container as well (3.4, 40 GiB): the table
			 * call has no class guard
			 */
			if (ret == -EINVAL && kind == REFS_WA_PAGE) {
				pl.lcn = p->lcn;
				ret = refs_atable_set(al, REFS_AT_MEDIUM, p->lcn,
						      ps->cpp, true);
			}
		} else {
			ret = refs_alloc_take(al, kind, ps->cpp, &pl);
		}
		if (ret) {
			printf("        # page %u at 0x%llx kind %d table 0x%llx: %d\n",
			       i, (unsigned long long)p->lcn, kind,
			       (unsigned long long)p->tid, ret);
			return ret;
		}
		got[(*ngot)++] = pl.lcn;
	}
	return 0;
}

/* Encode a row the way the capture holds it: the bytes to compare */
static u32 enc(const struct refs_arow *r, u8 *buf)
{
	u32 len = 0;

	if (refs_arow_encode(r, buf, 4096, &len))
		return 0;
	return len;
}

struct stats {
	u32 rows, nc_hint_diff;
};

/*
 * One table, every byte of every row equal to the capture's, +0x16 of the
 * rows of format 1 excepted where it is a hint (H): 3.4 rows without a
 * live page or without bitmap must match (V, Q-097), the others are counted.
 */
static void cmp_table(struct kunit *test, const char *name,
		      const struct refs_alloc *win, struct refs_alloc *al,
		      enum refs_atab tbl, struct stats *st)
{
	struct refs_aemit em;
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_alloc_emit(al, tbl, &em), 0);
	if (win->t[tbl].n != em.n)
		printf("        # %s table %d: %u rows, capture %u\n", name, tbl,
		       em.n, win->t[tbl].n);
	KUNIT_ASSERT_EQ(test, em.n, win->t[tbl].n);
	for (i = 0; i < em.n; i++) {
		const struct refs_arow *w = &win->t[tbl].rows[i];
		const u8 *ov = em.row[i].val;
		u8 wb[4096];
		u32 wl = enc(w, wb);
		bool nc_differs;

		st->rows++;
		KUNIT_ASSERT_TRUE(test, wl > 0);
		KUNIT_EXPECT_EQ(test, refs_le64(em.row[i].key), w->start);
		KUNIT_EXPECT_EQ(test, refs_le64(em.row[i].key + 8), w->len);
		KUNIT_EXPECT_EQ(test, em.row[i].vlen, wl);
		if (em.row[i].vlen != wl)
			continue;
		nc_differs = refs_le16(ov + 0x16) != refs_le16(wb + 0x16);
		if (nc_differs) {
			bool v = wb[0x15] == 2 ||
				 (win->minor == 4 &&
				  (!w->bm || !refs_arow_set_bits(w)));

			if (v) {
				printf("        # %s table %d row 0x%llx: +0x16 %u, capture %u\n",
				       name, tbl, (unsigned long long)w->start,
				       refs_le16(ov + 0x16), refs_le16(wb + 0x16));
				KUNIT_EXPECT_TRUE(test, false);
			} else {
				st->nc_hint_diff++;
			}
		}
		/* flags, bitmap offset, row format, free count, every bitmap byte */
		if (memcmp(ov, wb, 0x16) || memcmp(ov + 0x18, wb + 0x18, wl - 0x18)) {
			printf("        # %s table %d row 0x%llx differs\n", name,
			       tbl, (unsigned long long)w->start);
			KUNIT_EXPECT_TRUE(test, false);
		}
	}
	/* the summary area, every byte */
	KUNIT_EXPECT_EQ(test, em.area_len, win->area[tbl].len);
	if (memcmp(em.area, win->area[tbl].b, win->area[tbl].len)) {
		u32 w;

		for (w = 0; w < win->area[tbl].len; w += 8)
			if (memcmp(em.area + w, win->area[tbl].b + w, 8)) {
				printf("        # %s table %d area +0x%x: %llx, capture %llx\n",
				       name, tbl, w,
				       (unsigned long long)refs_le64(em.area + w),
				       (unsigned long long)refs_le64(win->area[tbl].b + w));
				break;
			}
		KUNIT_EXPECT_TRUE(test, false);
	}
	refs_alloc_emit_release(&em);
}

static void cmp_conts(struct kunit *test, const char *name,
		      const struct refs_alloc *win, const struct refs_alloc *al,
		      bool exact)
{
	u64 sa = 0, sb = 0, ma = 0, mb = 0;
	u32 i;

	KUNIT_ASSERT_EQ(test, al->ncont, win->ncont);
	for (i = 0; i < win->ncont; i++) {
		u8 wv[0xE0] = {}, ov[0xE0] = {};

		KUNIT_EXPECT_EQ(test, al->cont[i].flags, win->cont[i].flags);
		KUNIT_EXPECT_EQ(test, al->cont[i].start, win->cont[i].start);
		KUNIT_EXPECT_EQ(test, al->cont[i].id, win->cont[i].id);
		/* the fields the allocator writes into a row */
		KUNIT_ASSERT_EQ(test, refs_alloc_cont_fill(win, i, wv, sizeof(wv)), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_cont_fill(al, i, ov, sizeof(ov)), 0);
		sa += win->cont[i].alloc;
		sb += al->cont[i].alloc;
		ma += win->cont[i].meta;
		mb += al->cont[i].meta;
		if (exact && win->minor == 4 &&
		    (al->cont[i].alloc != win->cont[i].alloc ||
		     al->cont[i].meta != win->cont[i].meta)) {
			printf("        # %s cont %u: 0x%llx 0x%llx, capture 0x%llx 0x%llx\n",
			       name, i, (unsigned long long)al->cont[i].alloc,
			       (unsigned long long)al->cont[i].meta,
			       (unsigned long long)win->cont[i].alloc,
			       (unsigned long long)win->cont[i].meta);
			KUNIT_EXPECT_TRUE(test, false);
		}
	}
	KUNIT_EXPECT_EQ(test, sb, sa);
	KUNIT_EXPECT_EQ(test, mb, ma);
}

static int cmp_u64(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;

	return x < y ? -1 : x > y;
}

/*
 * First-fit run: only the page places differ. Every cluster that is no page
 * of either side is allocated in both or free in both, and the summary
 * areas are equal byte for byte (free count and metadata count follow the
 * number of pages, not their places).
 */
static void cmp_semantic(struct kunit *test, const char *name,
			 const struct refs_alloc *win, struct refs_alloc *al,
			 u64 *pg, u32 npg, u32 cpp)
{
	u64 c, diff = 0;
	u32 k = 0, t;

	qsort(pg, npg, sizeof(*pg), cmp_u64);
	for (c = 0; c < win->clusters; c++) {
		while (k < npg && pg[k] + cpp <= c)
			k++;
		if (k < npg && pg[k] <= c)
			continue;
		if (refs_alloc_is_free(win, c) != refs_alloc_is_free(al, c)) {
			if (!diff)
				printf("        # %s: cluster 0x%llx differs\n", name,
				       (unsigned long long)c);
			diff++;
		}
	}
	KUNIT_EXPECT_EQ(test, diff, 0);
	for (t = 0; t < REFS_AT_COUNT; t++) {
		struct refs_aemit em;

		KUNIT_ASSERT_EQ(test, refs_alloc_emit(al, t, &em), 0);
		KUNIT_EXPECT_EQ(test, em.area_len, win->area[t].len);
		if (memcmp(em.area, win->area[t].b, win->area[t].len)) {
			printf("        # %s table %u: summary area differs\n",
			       name, t);
			KUNIT_EXPECT_TRUE(test, false);
		}
		refs_alloc_emit_release(&em);
	}
}

static void one_image(struct kunit *test, int idx)
{
	const struct image *im = &images[idx];
	struct refs_dev *file = NULL, *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_alloc *win, *al;
	struct pages *ps;
	struct lay *ly;
	u64 *got;
	u32 ngot, run, i;
	int ret;
	char name[64];

	snprintf(name, sizeof(name), "%s 3.%u %uK", im->dataset, im->minor,
		 im->cluster_size / 1024);
	win = calloc(1, sizeof(*win));
	al = calloc(1, sizeof(*al));
	ps = calloc(1, sizeof(*ps));
	ly = calloc(1, sizeof(*ly));
	got = calloc(2 * MAX_PAGES, sizeof(*got));
	KUNIT_ASSERT_TRUE(test, win && al && ps && ly && got);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(im->path, &file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, im->offset, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, win), 0);
	KUNIT_ASSERT_EQ(test, collect_pages(vol, ps), 0);
	KUNIT_ASSERT_EQ(test, make_layout(im, vol, win, ly), 0);
	for (run = 0; run < 2; run++) {
		struct stats st = {};

		ret = refs_alloc_format(&ly->l, al);
		if (ret)
			printf("        # %s: format: %d (%s)\n", name, ret,
			       refs_alloc_qtext(al->why));
		KUNIT_ASSERT_EQ(test, ret, 0);
		/* the fixed set and the summaries, before any page */
		KUNIT_EXPECT_EQ(test, al->fixed.dual, win->fixed.dual);
		KUNIT_EXPECT_EQ(test, refs_fixed_clusters(&al->fixed),
				refs_fixed_clusters(&win->fixed));
		ret = take_pages(al, win, ps, &ly->l, run == 0, got, &ngot);
		if (ret)
			printf("        # %s: take %d after %u pages (%s)\n", name,
			       ret, ngot, refs_alloc_qtext(al->why));
		KUNIT_ASSERT_EQ(test, ret, 0);
		refs_alloc_commit(al);
		/* the places of both sides: the bits that may differ */
		for (i = 0; i < ps->n; i++)
			got[ngot + i] = ps->p[i].lcn;
		if (run == 0) {
			cmp_table(test, name, win, al, REFS_AT_MEDIUM, &st);
			cmp_table(test, name, win, al, REFS_AT_CONTAINER, &st);
			cmp_table(test, name, win, al, REFS_AT_SMALL, &st);
		} else {
			cmp_semantic(test, name, win, al, got, ngot + ps->n,
				     ps->cpp);
		}
		cmp_conts(test, name, win, al, run == 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(al, NULL), 0);
		if (run == 0) {
			u64 r1 = 0, r2 = 0;

			KUNIT_EXPECT_EQ(test, refs_alloc_reserve(al, &r1), 0);
			KUNIT_EXPECT_EQ(test, refs_alloc_reserve(win, &r2), 0);
			KUNIT_EXPECT_EQ(test, r1, r2);
		}
		printf("        # %s: %s: %u rows equal, %u +0x16 hints differ, %u pages\n",
		       name, run ? "first fit (rows not compared)" :
				   "capture places", st.rows, st.nc_hint_diff,
		       ps->n);
		refs_alloc_release(al);
	}
	refs_alloc_release(win);
	refs_volume_close(vol);
	refs_dev_put(dev);
	free(win);
	free(al);
	free(ps);
	free(ly);
	free(got);
}

static void fmt_vs_capture(struct kunit *test)
{
	int i, done = 0;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set or has no fmt images");
	for (i = 0; i < nimages; i++) {
		if (images[i].minor != 4 && images[i].minor != 7 &&
		    images[i].minor != 14)
			continue;
		one_image(test, i);
		done++;
	}
	if (!done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 format capture in the list");
}

static struct kunit_case refs_alloc_fmt_grid_test_cases[] = {
	KUNIT_CASE(fmt_vs_capture),
	{}
};

static struct kunit_suite refs_alloc_fmt_grid_test_suite = {
	.name = "refs_alloc_fmt_grid",
	.test_cases = refs_alloc_fmt_grid_test_cases,
};

kunit_test_suite(refs_alloc_fmt_grid_test_suite);
