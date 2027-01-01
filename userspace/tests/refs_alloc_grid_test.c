// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_grid_test.c - the allocator row codec on the Windows grid
 * images (spec 031 T006). Userspace only. The image list comes from
 * REFS_LAB_LIST (written by tests/lab/itest-images.sh); without it the case
 * is skipped, so "make test" does not need the lab. The images are only
 * read. Every row of tables 0x20, 0x21 and 0x22 of every 3.4, 3.7 and 3.14
 * image is decoded and encoded again and the bytes are compared with the
 * stored row; the free count of every row and the summary sums are computed
 * again from the raw bytes and compared with the stored values, and the
 * decoded rows then go through the self check together with
 * the summaries of the index roots (F-WR-018). The Windows images are
 * expected values here and never feed shipped code.
 *
 * Spec 031 Parts C to E on the same images: refs_alloc_open() reads the
 * three tables of the newest checkpoint (T028), the summary areas come
 * back as the bytes found (T029), and the fixed set equals what the strict
 * checker's own_fixed() marks (T027; its source is included below with its
 * three global functions renamed, so the real function is called).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_user.h"
#include "refs_volume.h"

/* the strict checker's S8 functions, for T027 */
#define refs_strict_supported refs_strict_supported_s8
#define refs_strict_run refs_strict_run_s8
#define refs_strict_free refs_strict_free_s8
#define refs_strict_new_fix refs_strict_new_fix_s8
#define refs_strict_new_run refs_strict_new_run_s8
#include "../refs_strict.c"
#undef refs_strict_supported
#undef refs_strict_run
#undef refs_strict_free

#define MAX_IMAGES	32

/* Index root summary of a root page (F-BTREE-014, F-WR-018) */
#define IROOT_OFF	0x50
#define IROOT_AREA	0x28
#define SUM_TOTAL	0x08
#define SUM_FREE	0x10
#define SUM_META	0x20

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
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

struct walk {
	struct refs_alloc *al;
	enum refs_atab tbl;
	unsigned int minor;
	u64 cont;
	unsigned int rows;
	unsigned int identical;
	unsigned int refused;
	unsigned int bitmap;
	unsigned int pinned;
	unsigned int errors;
	unsigned int free_bad;	/* free count against the stored bits */
	u64 freesum;		/* the rows' free clusters, from the raw bytes */
	u64 covered;		/* the clusters the rows cover */
};

/* Set bits among the first @n of a bitmap, counted here on the raw bytes */
static u64 raw_set_bits(const u8 *bm, u64 n)
{
	u64 c = 0, i;

	for (i = 0; i < n; i++)
		c += (bm[i / 8] >> (i % 8)) & 1;
	return c;
}

static int grid_row(void *ctx, const struct refs_row *row)
{
	struct walk *w = ctx;
	struct refs_arow a;
	u8 buf[8192];
	u32 len = 0;
	int ret;

	w->rows++;
	ret = refs_arow_decode(row, w->minor, w->cont, w->tbl, &a);
	if (ret) {
		w->refused++;
		printf("        # table %d: row refused (%d), key %u bytes, value %u bytes\n",
		       w->tbl, ret, row->key_len, row->val_len);
		return 0;
	}
	if (refs_arow_val_len(&a) != row->val_len ||
	    refs_arow_encode(&a, buf, sizeof(buf), &len) || len != row->val_len ||
	    memcmp(buf, row->val, len))
		w->errors++;
	else
		w->identical++;
	/*
	 * The free count and the summary sums again, independent of the
	 * codec: from the stored bytes only (F-WR-016, F-WR-018)
	 */
	{
		u64 rlen = refs_le64(row->val + 8);
		u16 stored = refs_le16(row->val + REFS_AROW_FREE_OFF);
		u64 free;

		if (row->val[REFS_AROW_BMOFF_OFF] == REFS_AROW_BMOFF_BITMAP) {
			free = rlen - raw_set_bits(row->val + REFS_AROW_BM_OFF, rlen);
			if (stored != free)
				w->free_bad++;
		} else if (stored == 0) {
			free = 0;
		} else {
			free = rlen;
			if (stored != (rlen > 0xFFFF ? 0xFFFF : rlen))
				w->free_bad++;
		}
		w->freesum += free;
		w->covered += rlen;
	}
	w->bitmap += !!a.bm;
	w->pinned += a.pinned;
	if (refs_atable_insert(w->al, w->tbl, &a)) {
		w->errors++;
		refs_arow_release(&a);
	}
	return 0;
}

/* The container rows of 3.4: +0x20 and +0x28 (F-CONT-007, F-WR-078) */
struct cwalk {
	struct refs_acont *c;
	u32 n;
	u32 cap;
	bool bad;
};

#define CONT_ALLOC_OFF	0x20
#define CONT_META_OFF	0x28
#define CONT_FLAGS_OFF	0x14
#define CONT_LEN_OFF	0x18

static int cont_row(void *ctx, const struct refs_row *row)
{
	struct cwalk *w = ctx;
	struct refs_acont *c;
	u32 cnt;

	/* only a container with one plain range has counters we can check */
	if (row->val_len < 0x50 || refs_le32(row->val + 0x4C) != 1 ||
	    (refs_le32(row->val + CONT_FLAGS_OFF) & 0xA))
		return 0;
	cnt = row->val_len;
	if (w->n == w->cap) {
		struct refs_acont *nc = realloc(w->c, (w->cap ? 2 * w->cap : 64) *
						       sizeof(*nc));

		if (!nc) {
			w->bad = true;
			return -ENOMEM;
		}
		w->c = nc;
		w->cap = w->cap ? 2 * w->cap : 64;
	}
	c = &w->c[w->n++];
	c->start = refs_le64(row->val + cnt - 16);
	c->len = refs_le64(row->val + CONT_LEN_OFF);
	c->alloc = refs_le64(row->val + CONT_ALLOC_OFF);
	c->meta = refs_le64(row->val + CONT_META_OFF);
	c->live = true;
	return 0;
}

static int read_sum(struct refs_volume *vol, int root, struct refs_asum *s)
{
	const struct refs_global_root *g = &vol->ck.groots[root];
	struct refs_page *pg;
	const u8 *a;
	int ret;

	ret = refs_page_read(&vol->pc, g->real ? NULL : &vol->cmap,
			     &vol->ck.roots[root], g->table_id, REFS_PAGE_ROOT,
			     &pg);
	if (ret)
		return ret;
	a = pg->data + IROOT_OFF + IROOT_AREA;
	s->have = true;
	s->total = refs_le64(a + SUM_TOTAL);
	s->free = refs_le64(a + SUM_FREE);
	s->meta = refs_le64(a + SUM_META);
	refs_page_put(pg);
	return 0;
}

static void lab_alloc_row_round_trip(struct kunit *test)
{
	static const struct { int root; enum refs_atab tbl; } roots[] = {
		{ REFS_ROOT_ALLOC_CONTAINER, REFS_AT_CONTAINER },
		{ REFS_ROOT_ALLOC_MEDIUM, REFS_AT_MEDIUM },
		{ REFS_ROOT_ALLOC_SMALL, REFS_AT_SMALL },
	};
	unsigned int done = 0, total_rows = 0, total_same = 0;
	int i, k;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_alloc al;
		struct refs_acheck rep = {};
		unsigned int rows = 0, same = 0, bm = 0, pinned = 0;
		u64 sums_raw[REFS_AT_COUNT][2] = {};
		unsigned int conts = 0, cont_bad = 0;
		int ret;

		if (images[i].minor != 4 && images[i].minor != 7 &&
		    images[i].minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, refs_filedev_open(images[i].path, &file), 0);
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, images[i].offset,
							   &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_init(&al, vol->vbr.minor,
						      vol->vbr.clusters,
						      vol->vbr.clusters_per_container),
				0);
		for (k = 0; k < 3; k++) {
			const struct refs_global_root *g =
				&vol->ck.groots[roots[k].root];
			struct refs_tree t = {
				.pc = &vol->pc, .cmap = g->real ? NULL : &vol->cmap,
				.root = &vol->ck.roots[roots[k].root],
				.table_id = g->table_id,
			};
			struct walk w = { .al = &al, .tbl = roots[k].tbl,
					  .minor = vol->vbr.minor,
					  .cont = vol->vbr.clusters_per_container };

			KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, grid_row, &w, NULL), 0);
			KUNIT_EXPECT_EQ(test, w.refused, 0);
			KUNIT_EXPECT_EQ(test, w.errors, 0);
			KUNIT_EXPECT_EQ(test, w.free_bad, 0);
			sums_raw[roots[k].tbl][0] = w.freesum;
			sums_raw[roots[k].tbl][1] = w.covered;
			KUNIT_EXPECT_EQ(test, w.identical, w.rows);
			rows += w.rows;
			same += w.identical;
			bm += w.bitmap;
			pinned += w.pinned;
		}
		/* 3.4: +0x20 of every container from the 0x21 rows (F-WR-078) */
		if (vol->vbr.minor == 4) {
			struct cwalk cw = {};
			const struct refs_global_root *g =
				&vol->ck.groots[REFS_ROOT_CONTAINER];
			struct refs_tree ct = {
				.pc = &vol->pc, .cmap = g->real ? NULL : &vol->cmap,
				.root = &vol->ck.roots[REFS_ROOT_CONTAINER],
				.table_id = g->table_id,
			};

			KUNIT_ASSERT_EQ(test, refs_tree_iter(&ct, cont_row, &cw, NULL), 0);
			KUNIT_EXPECT_GT(test, cw.n, 0);
			KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(&al, cw.c, cw.n), 0);
			for (k = 0; k < (int)cw.n; k++)
				if (cw.c[k].alloc != refs_alloc_cont_alloc(&al, cw.c[k].start,
									   cw.c[k].len)) {
					printf("        # cont 0x%llx: +0x20 %llu, rows %llu\n",
					       (unsigned long long)cw.c[k].start,
					       (unsigned long long)cw.c[k].alloc,
					       (unsigned long long)refs_alloc_cont_alloc(&al,
						       cw.c[k].start, cw.c[k].len));
					cont_bad++;
				}
			conts += cw.n;
			free(cw.c);
		}
		/* the summaries of tables 0x21 and 0x20 against the rows */
		ret = read_sum(vol, REFS_ROOT_ALLOC_MEDIUM, &al.sum[REFS_AT_MEDIUM]);
		KUNIT_EXPECT_EQ(test, ret, 0);
		ret = read_sum(vol, REFS_ROOT_ALLOC_CONTAINER,
			       &al.sum[REFS_AT_CONTAINER]);
		KUNIT_EXPECT_EQ(test, ret, 0);
		/*
		 * the stored summaries equal the sums computed from the raw
		 * rows: free clusters of 0x21 and 0x20 (V), the volume's
		 * clusters for 0x21 and the covered clusters for 0x20 (V)
		 */
		KUNIT_EXPECT_EQ(test, al.sum[REFS_AT_MEDIUM].free,
				sums_raw[REFS_AT_MEDIUM][0]);
		KUNIT_EXPECT_EQ(test, al.sum[REFS_AT_CONTAINER].free,
				sums_raw[REFS_AT_CONTAINER][0]);
		KUNIT_EXPECT_EQ(test, al.sum[REFS_AT_MEDIUM].total,
				vol->vbr.clusters);
		KUNIT_EXPECT_EQ(test, al.sum[REFS_AT_CONTAINER].total,
				sums_raw[REFS_AT_CONTAINER][1]);
		/* the free sum the rows decode to equals it as well */
		KUNIT_EXPECT_EQ(test, sums_raw[REFS_AT_MEDIUM][0],
				al.sum[REFS_AT_MEDIUM].free);
		ret = refs_alloc_check(&al, &rep);
		if (ret)
			printf("        # %s: check: %s (table %d, start 0x%llx)\n",
			       images[i].dataset, refs_acheck_text(rep.code),
			       rep.table, (unsigned long long)rep.start);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, cont_bad, 0);
		printf("        # %s 3.%u %uK: %u rows (%u bm, %u pinned), %u same, %u conts\n",
		       images[i].dataset, images[i].minor,
		       images[i].cluster_size / 1024, rows, bm, pinned, same,
		       conts);
		total_rows += rows;
		total_same += same;
		done++;
		refs_alloc_release(&al);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %u images, %u rows, %u byte-identical\n", done,
	       total_rows, total_same);
	if (!done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 image in the list");
	KUNIT_EXPECT_EQ(test, total_same, total_rows);
	KUNIT_EXPECT_GT(test, total_rows, 0);
}

static int open_image(struct kunit *test, int i, struct refs_dev **file,
		      struct refs_dev **dev, struct refs_volume **vol)
{
	if (images[i].minor != 4 && images[i].minor != 7 && images[i].minor != 14)
		return 1;
	KUNIT_ASSERT_EQ(test, refs_filedev_open(images[i].path, file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(*file, images[i].offset, dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(*dev, NULL, vol), 0);
	return 0;
}

/* The raw table-specific area of a root page, to compare with the emitted one */
static int raw_area(struct refs_volume *vol, int root, u8 *out, u32 *len)
{
	const struct refs_global_root *g = &vol->ck.groots[root];
	struct refs_iroot ir;
	struct refs_page *pg;
	int ret;

	ret = refs_page_read(&vol->pc, g->real ? NULL : &vol->cmap,
			     &vol->ck.roots[root], g->table_id, REFS_PAGE_ROOT, &pg);
	if (ret)
		return ret;
	ret = refs_iroot_parse(pg->data + 0x50, pg->size - 0x50, &ir);
	if (!ret) {
		*len = ir.ihdr_off - ir.fixed;
		memcpy(out, pg->data + 0x50 + ir.fixed, *len);
	}
	refs_page_put(pg);
	return ret;
}

/* T028, T029, T017, T014 on the grid: open the allocator of every image */
static void lab_alloc_open(struct kunit *test)
{
	static const int roots[REFS_AT_COUNT] = {
		REFS_ROOT_ALLOC_CONTAINER, REFS_ROOT_ALLOC_MEDIUM,
		REFS_ROOT_ALLOC_SMALL,
	};
	unsigned int done = 0, unknown_total = 0;
	int i;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_alloc al;
		struct refs_acheck rep = {};
		unsigned int cls[REFS_ACLS_COUNT] = {};
		u64 fixed, marked, c, res;
		u32 k, rows = 0, len;
		int ret;

		if (open_image(test, i, &file, &dev, &vol))
			continue;
		ret = refs_alloc_open(vol, NULL, &al);
		KUNIT_ASSERT_EQ(test, ret, 0);
		for (k = 0; k < REFS_AT_COUNT; k++)
			rows += al.t[k].n;
		KUNIT_EXPECT_GT(test, rows, 0);
		KUNIT_EXPECT_EQ(test, al.ncont, vol->cmap.count);
		/* the tables, summaries and container counters are consistent */
		ret = refs_alloc_check(&al, &rep);
		if (ret)
			printf("        # %s 3.%u: check: %s (table %d, start 0x%llx)\n",
			       images[i].dataset, images[i].minor,
			       refs_acheck_text(rep.code), rep.table,
			       (unsigned long long)rep.start);
		KUNIT_EXPECT_EQ(test, ret, 0);
		/* T029: the summary areas come back as found */
		for (k = 0; k < REFS_AT_COUNT; k++) {
			u8 raw[REFS_AAREA_MAX], out[REFS_AAREA_MAX];
			u32 rlen = 0;

			KUNIT_ASSERT_EQ(test, raw_area(vol, roots[k], raw, &rlen), 0);
			KUNIT_ASSERT_EQ(test,
					refs_alloc_asum_emit(&al, k, out,
							     sizeof(out), &len),
					0);
			KUNIT_EXPECT_EQ(test, len, rlen);
			KUNIT_EXPECT_EQ(test, memcmp(raw, out, rlen), 0);
		}
		/* T026: every cluster of the fixed set is allocated in the tables */
		fixed = refs_fixed_clusters(&al.fixed);
		marked = refs_fixed_marked(&al);
		for (k = 0; k < al.fixed.nrun; k++)
			for (c = al.fixed.run[k].start;
			     c < al.fixed.run[k].start + al.fixed.run[k].len; c++)
				if (refs_alloc_is_free(&al, c)) {
					printf("        # %s: fixed cluster 0x%llx is free\n",
					       images[i].dataset, (unsigned long long)c);
					KUNIT_EXPECT_TRUE(test, false);
				}
		/* T014, T017: the classes, and virtual back to real */
		for (k = 0; k < al.ncont; k++) {
			enum refs_acls cl = refs_alloc_class(&al, &al.cont[k]);
			u64 v, back;

			cls[cl]++;
			KUNIT_ASSERT_EQ(test, refs_alloc_virt(&al, REFS_WA_PAGE,
							      al.cont[k].start, 1, &v), 0);
			KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&vol->cmap, v, &back), 0);
			KUNIT_EXPECT_EQ(test, back, al.cont[k].start);
		}
		KUNIT_EXPECT_GT(test, cls[REFS_ACLS_META], 0);
		KUNIT_EXPECT_GT(test, cls[REFS_ACLS_OWN20], 0);
		KUNIT_EXPECT_GT(test, cls[REFS_ACLS_OWN22], 0);
		KUNIT_EXPECT_GT(test, cls[REFS_ACLS_LOG], 0);
		KUNIT_EXPECT_EQ(test, cls[REFS_ACLS_TAIL], 1);
		unknown_total += cls[REFS_ACLS_UNKNOWN];
		printf("        # %s 3.%u %uK: %u rows, %u containers:",
		       images[i].dataset, images[i].minor,
		       images[i].cluster_size / 1024, rows, al.ncont);
		for (k = 0; k < REFS_ACLS_COUNT; k++)
			printf(" %s %u", refs_acls_name(k), cls[k]);
		printf("\n");
		KUNIT_EXPECT_EQ(test, refs_alloc_reserve(&al, &res), 0);
		printf("        #   reserve %llu free %llu budget %llu\n",
		       (unsigned long long)res,
		       (unsigned long long)al.sum[REFS_AT_MEDIUM].free,
		       (unsigned long long)refs_alloc_budget(&al));
		printf("        #   fixed %llu marked %llu dual %d hold %u%s data %llu\n",
		       (unsigned long long)fixed, (unsigned long long)marked,
		       al.fixed.dual, al.hold.n,
		       al.hold_unknown ? " (unknown)" : "",
		       (unsigned long long)refs_alloc_free_data(&al));
		done++;
		refs_alloc_release(&al);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %u images opened, %u containers of unknown class\n", done,
	       unknown_total);
	if (!done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 image in the list");
	KUNIT_EXPECT_EQ(test, unknown_total, 0);
}

/* T027: the fixed set against own_fixed() of the strict checker's S8 */
static void lab_alloc_fixed_s8(struct kunit *test)
{
	unsigned int done = 0, skipped = 0;
	int i;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_alloc al;
		struct refs_strict_report r = {};
		struct strict st = { .r = &r };
		u64 c, runs_s8 = 0;
		u32 diff = 0;

		if (open_image(test, i, &file, &dev, &vol))
			continue;
		KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, &al), 0);
		st.vol = vol;
		st.nclusters = vol->vbr.clusters;
		st.owned = calloc((st.nclusters + 7) / 8, 1);
		KUNIT_ASSERT_NOT_NULL(test, st.owned);
		check_alloc_table(&st, REFS_ROOT_ALLOC_MEDIUM);
		check_alloc_table(&st, REFS_ROOT_ALLOC_CONTAINER);
		check_alloc_table(&st, REFS_ROOT_ALLOC_SMALL);
		/* nothing but the fixed set has been marked so far */
		own_fixed(&st);
		if (st.s8_off) {
			skipped++;
		} else {
			bool prev = false;

			for (c = 0; c < st.nclusters; c++) {
				bool a = bit(st.owned, c);
				bool b = refs_fixed_overlaps(&al.fixed, c, 1, NULL);

				if (a != b)
					diff++;
				if (a && !prev)
					runs_s8++;
				prev = a;
			}
			KUNIT_EXPECT_EQ(test, diff, 0);
			KUNIT_EXPECT_EQ(test, runs_s8, al.fixed.nrun);
			done++;
		}
		printf("        # %s 3.%u %uK: S8 %llu runs, ours %u, %u clusters differ%s\n",
		       images[i].dataset, images[i].minor,
		       images[i].cluster_size / 1024, (unsigned long long)runs_s8,
		       al.fixed.nrun, diff, st.s8_off ? " (S8 skipped)" : "");
		for (c = 0; c < st.nrows; c++)
			free((void *)st.rows[c].bm);
		free(st.rows);
		free(st.owned);
		refs_strict_free_s8(&r);
		refs_alloc_release(&al);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	if (!done)
		kunit_skip(test, "no image S8 could be run on");
	KUNIT_EXPECT_EQ(test, skipped, 0);
}

static struct kunit_case refs_alloc_grid_test_cases[] = {
	KUNIT_CASE(lab_alloc_row_round_trip),
	KUNIT_CASE(lab_alloc_open),
	KUNIT_CASE(lab_alloc_fixed_s8),
	{}
};

static struct kunit_suite refs_alloc_grid_test_suite = {
	.name = "refs_alloc_grid",
	.test_cases = refs_alloc_grid_test_cases,
};

kunit_test_suite(refs_alloc_grid_test_suite);
