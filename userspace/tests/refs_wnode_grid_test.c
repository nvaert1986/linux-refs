// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wnode_grid_test.c - the B+ tree writer's node and page checks on
 * the Windows grid images (spec 032 T003, T015). Userspace only. The image
 * list comes from REFS_LAB_LIST (written by tests/lab/itest-images.sh);
 * without it the case is skipped, so "make test" does not need the lab. The
 * images are only read. Every page of the global tables and of every
 * directory table of every 3.4, 3.7 and 3.14 image is checked by the strict
 * structure checks of F-BTREE-062 and the row forms of F-BTREE-066 and
 * F-BTREE-067, loaded into a node with the table's own key order (dead rows
 * dropped and counted), and written again by the page builder; the new page
 * is checked as a plain page of the writer (key index high bits, base key,
 * node flags 0x08 and 0x04), read back by the reader with the same rows, and
 * every live row has the same size, key offset, value offset and lengths as
 * the Windows row it came from. The Windows images are expected values here
 * and never feed shipped code.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_ns.h"
#include "refs_upcase.h"
#include "refs_wpage.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wnode.h"
#include "tests/refs_wchk.h"

#define MAX_IMAGES	32
#define MAX_DIRS	20000
#define MAX_TABLES	4096

struct image {
	char path[4096];
	u64 offset;
	unsigned int minor;
	u32 cluster_size;
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16], ds[32], rest1[4096], rest2[4096];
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
			   im->path, &off, ver, &cs, ds, rest1, rest2) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

struct seen {
	const struct refs_volume *vol;
	const u16 *upcase;
	u32 pages;
	u32 roots;
	u32 inner;
	u32 bad_chk;
	u32 bad_load;
	u32 refused;	/* compact rows: stream tables, not written */
	u32 bad_rows;
	u32 bad_emit;
	u32 with_dead;
	u64 dead_rows;
	u64 dead_bytes;
	u64 rows;
	u64 tid[MAX_TABLES];	/* the tables seen, with the schema of their root */
	u32 sch[MAX_TABLES];
	u32 ntables;
	u32 delta_keys;	/* node flag 0x08 pages, rewritten plain */
	u32 first_bad_printed;
	u32 bad_layout;	/* rows whose layout differs from the Windows row */
	u32 bad_flags;	/* node flags 0x3 or the writer's 0x04 wrong */
	u32 stale_prop2;	/* Windows pages whose 0x04 differs from F-WR-077 */
	u32 high_bits;	/* Windows key index entries with other high bits */
	u64 layout_rows;
	u64 inkey_rows;	/* 0x39 name rows in their own form */
	u32 emb_roots;	/* embedded record roots written again */
	u64 emb_rows;
	u32 emb_bad;	/* their rows laid out differently */
};

/* Schema of a table: its root page was read first, else the global roots */
static u32 schema_of(const struct seen *s, u64 table_id)
{
	u32 i;

	for (i = 0; i < s->ntables; i++)
		if (s->tid[i] == table_id)
			return s->sch[i];
	for (i = 0; i < s->vol->ck.nroots; i++)
		if (s->vol->ck.groots[i].table_id == table_id)
			return s->vol->ck.groots[i].schema;
	return 0;
}

static bool same_rows(const struct refs_wnode *n, const struct refs_page *pg)
{
	u32 i, used = 0;

	if (n->nrows != pg->nrows || n->level != pg->level ||
	    n->root != pg->root || n->table_id != pg->table_id)
		return false;
	for (i = 0; i < pg->nrows; i++) {
		struct refs_row row;
		const struct refs_wrow *r = &n->rows[i];

		refs_page_row(pg, i, &row);
		if (r->key_len != row.key_len || r->val_len != row.val_len ||
		    r->flags != row.flags ||
		    memcmp(r->key, row.key, row.key_len) ||
		    memcmp(r->val, row.val, row.val_len))
			return false;
		used += r->size + 4;
	}
	return used == n->used;
}

/* The key order of a table the test knows, with its context */
static refs_key_cmp cmp_for(const struct seen *s, u64 table_id, const void **ctx)
{
	*ctx = NULL;
	if (table_id == REFS_TID_OBJECT || table_id == REFS_TID_OBJECT2)
		return refs_cmp_obj_key;
	if (table_id == REFS_TID_CONTAINER || table_id == REFS_TID_CONTAINER2)
		return refs_cmp_u64_pair;
	if (schema_of(s, table_id) == 0x130 && s->upcase) {
		*ctx = s->upcase;
		return refs_ns_key_cmp;
	}
	return NULL;
}

/* Header of the row the key index entry @i names */
static const u8 *row_of(const struct refs_page *pg, u32 i)
{
	const u8 *h = pg->data + pg->ihdr;

	return h + (refs_le32(h + refs_le32(h + REFS_IHDR_KIDX_START_OFF) +
			      4 * i) & 0xFFFF);
}

/* Rows of two pages that differ in layout, in key index order */
static u32 layout_diff(const struct refs_page *a, const struct refs_page *b)
{
	u32 i, bad = 0;

	for (i = 0; i < a->nrows; i++) {
		const u8 *x = row_of(a, i), *y = row_of(b, i);

		if (memcmp(x + REFS_ROW_SIZE_OFF, y + REFS_ROW_SIZE_OFF, 4) ||
		    memcmp(x + REFS_ROW_KEY_OFF_OFF, y + REFS_ROW_KEY_OFF_OFF, 4) ||
		    memcmp(x + REFS_ROW_FLAGS_OFF, y + REFS_ROW_FLAGS_OFF, 8))
			bad++;
	}
	return bad;
}

/* The order of the rows of a page, as the comparator of a node built from it */
static int cmp_page_order(const void *ctx, const u8 *a, u16 alen, const u8 *b,
			  u16 blen, int *res)
{
	const struct refs_page *pg = ctx;
	int ia = -1, ib = -1;
	u32 i;

	for (i = 0; i < pg->nrows; i++) {
		struct refs_row r;

		refs_page_row(pg, i, &r);
		if (r.key_len == alen && !memcmp(r.key, a, alen))
			ia = i;
		if (r.key_len == blen && !memcmp(r.key, b, blen))
			ib = i;
	}
	*res = ia - ib;
	return ia < 0 || ib < 0 ? -EINVAL : 0;
}

/*
 * The record roots embedded in the leaf rows of this page (flag 0x1, F-REC-002):
 * their rows go through a node and a page of the builder, and the row
 * layout must be the one Windows wrote, the 0x39 name rows of 3.7 and 3.14
 * with their value inside the key (F-BTREE-067) included
 */
static void embedded_layouts(struct seen *s, const struct refs_page *pg)
{
	const struct refs_vbr *v = &s->vol->vbr;
	u32 i;

	for (i = 0; i < pg->nrows && !pg->level; i++) {
		struct refs_row row;
		struct refs_page emb = {}, back = {};
		struct refs_wpage_args a;
		struct refs_wpage wp;
		struct refs_wnode n;
		u64 lcns[REFS_REF_LCNS] = { 1, 2, 3, 4 };
		u32 j, tsa_len;
		bool ok = true;

		for (j = v->clusters_per_page; j < REFS_REF_LCNS; j++)
			lcns[j] = 0;
		refs_page_row(pg, i, &row);
		if (!(row.flags & REFS_ROW_FLAG_EMBEDDED) || row.val_len < 0x28 ||
		    refs_node_embedded(&emb, row.val, row.val_len, pg->table_id, 0) ||
		    emb.level || emb.v1x)
			continue;
		tsa_len = emb.ihdr - REFS_IROOT_MIN_FIXED;
		if (refs_wnode_init(&n, v, pg->table_id, emb.schema, 0, true,
				    emb.data + REFS_IROOT_MIN_FIXED, tsa_len,
				    cmp_page_order, &emb))
			continue;
		for (j = 0; j < emb.nrows && ok; j++) {
			struct refs_row r;

			refs_page_row(&emb, j, &r);
			/* rows the page builder does not write are left out */
			if (r.flags & ~REFS_ROW_FLAG_EMBEDDED)
				ok = false;
			else if (refs_wnode_add(&n, r.key, r.key_len, r.val,
						r.val_len, r.flags))
				ok = false;
		}
		refs_wnode_args(&n, &a);
		a.volsig = s->vol->sb.volsig;
		a.lcns = lcns;
		if (ok && !refs_wpage_init(&wp, &a)) {
			if (!refs_wnode_emit(&n, &wp) && !refs_wpage_seal(&wp)) {
				back.data = wp.data;
				back.size = wp.size;
				if (!refs_page_parse(&back, lcns, s->vol->sb.volsig,
						     pg->table_id, REFS_PAGE_ROOT)) {
					s->emb_rows += emb.nrows;
					s->emb_bad += layout_diff(&emb, &back);
					for (j = 0; j < n.nrows; j++)
						s->inkey_rows += n.rows[j].inkey;
				}
			} else {
				s->emb_bad++;
			}
			refs_wpage_free(&wp);
		}
		refs_wnode_release(&n);
		s->emb_roots++;
	}
}

static void page_seen(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct seen *s = ctx;
	const struct refs_volume *vol = s->vol;
	struct refs_wpage_args a;
	struct refs_wpage wp;
	struct refs_wnode n;
	struct refs_page back = {};
	u64 self[REFS_REF_LCNS] = {};
	const char *why = NULL;
	const void *cctx;
	refs_key_cmp cmp;
	u32 schema;
	u8 want_flags;
	u32 j;
	int ret;

	if (pg->root && s->ntables < MAX_TABLES) {
		s->tid[s->ntables] = pg->table_id;
		s->sch[s->ntables++] = pg->schema;
	}
	schema = pg->root ? pg->schema : schema_of(s, pg->table_id);
	cmp = cmp_for(s, pg->table_id, &cctx);
	s->pages++;
	s->rows += pg->level ? 0 : pg->nrows;
	if (pg->root)
		s->roots++;
	if (pg->level)
		s->inner++;
	if (pg->node_flags & 0x08)
		s->delta_keys++;
	if (refs_wchk_page(pg, &vol->vbr, schema, WCHK_FORMS, cmp, cctx, &why)) {
		s->bad_chk++;
		if (s->first_bad_printed++ < 3)
			printf("        # F-BTREE-062: table 0x%llx lcn 0x%llx: %s\n",
			       (unsigned long long)pg->table_id,
			       (unsigned long long)lcns[0], why);
	}
	/* the Windows page against the writer's plain form */
	if (!!(pg->node_flags & 0x04) != !!(refs_wpage_schema_flags(schema) & 0x04))
		s->stale_prop2++;
	for (j = 0; j < pg->nrows; j++)
		if ((refs_le32(pg->data + pg->ihdr +
			       refs_le32(pg->data + pg->ihdr +
					 REFS_IHDR_KIDX_START_OFF) + 4 * j) >> 16) !=
		    0xFFFF)
			s->high_bits++;
	ret = refs_wnode_load(&n, &vol->vbr, pg, schema, cmp, cctx);
	if (ret == -EOPNOTSUPP) {
		s->refused++;
		return;
	}
	if (ret) {
		s->bad_load++;
		return;
	}
	for (j = 0; j < n.nrows; j++)
		s->inkey_rows += n.rows[j].inkey;
	if (n.dead_rows)
		s->with_dead++;
	s->dead_rows += n.dead_rows;
	s->dead_bytes += n.dead_bytes;
	if (!same_rows(&n, pg))
		s->bad_rows++;
	/* the page again, at the page's own (virtual) LCNs */
	for (j = 0; j < vol->vbr.clusters_per_page; j++)
		self[j] = refs_le64(pg->data + REFS_HDR_SELF_LCN_OFF + 8 * j);
	refs_wnode_args(&n, &a);
	a.volsig = vol->sb.volsig;
	a.clock = refs_le64(pg->data + REFS_HDR_CLOCK_OFF);
	a.lcns = self;
	ret = refs_wpage_init(&wp, &a);
	if (!ret)
		ret = refs_wnode_emit(&n, &wp);
	if (!ret)
		ret = refs_wpage_seal(&wp);
	if (ret) {
		if (s->first_bad_printed++ < 3)
			printf("        # emit table 0x%llx: %d (%u rows, used %u of %u)\n",
			       (unsigned long long)pg->table_id, ret, n.nrows,
			       n.used, refs_wnode_cap(&n));
		s->bad_emit++;
		refs_wpage_free(&wp);
		refs_wnode_release(&n);
		return;
	}
	back.data = wp.data;
	back.size = wp.size;
	ret = refs_page_parse(&back, self, vol->sb.volsig, pg->table_id,
			      pg->root ? REFS_PAGE_ROOT : 0);
	if (ret || !same_rows(&n, &back) || back.pages_below != pg->pages_below ||
	    back.tree_rows != pg->tree_rows ||
	    refs_wchk_page(&back, &vol->vbr, schema, WCHK_WRITER, cmp, cctx,
			   &why)) {
		if (s->first_bad_printed++ < 3)
			printf("        # written page: table 0x%llx: %d %s\n",
			       (unsigned long long)pg->table_id, ret,
			       why ? why : "");
		s->bad_emit++;
	} else {
		/* node flags: root and inner as the Windows page, 0x04 by schema */
		want_flags = (pg->root ? 0x2 : 0) | (pg->level ? 0x1 : 0) |
			     refs_wpage_schema_flags(schema);
		if (back.node_flags != want_flags ||
		    (back.node_flags & 3) != (pg->node_flags & 3))
			s->bad_flags++;
		/* every live row as the Windows row: size, offsets, lengths */
		s->layout_rows += pg->nrows;
		s->bad_layout += layout_diff(pg, &back);
	}
	refs_wpage_free(&wp);
	refs_wnode_release(&n);
	embedded_layouts(s, pg);
}

static int skip_row(void *ctx, const struct refs_row *row)
{
	return 0;
}

struct dirs {
	u64 *id;
	u32 n;
};

static int add_dir(void *ctx, const struct refs_entry *e)
{
	struct dirs *d = ctx;

	if (e->is_dir && d->n < MAX_DIRS)
		d->id[d->n++] = e->dir_id;
	return 0;
}

static void lab_wnode_pages(struct kunit *test)
{
	u32 total_pages = 0, total_bad = 0, done = 0;
	int i;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_ns *ns = NULL;
		u16 *upcase = NULL;
		struct seen s = {};
		struct dirs d = { .id = calloc(MAX_DIRS, sizeof(u64)) };
		u32 k, g;

		KUNIT_ASSERT_NOT_NULL(test, d.id);
		if (images[i].minor != 4 && images[i].minor != 7 &&
		    images[i].minor != 14) {
			free(d.id);
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_filedev_open(images[i].path, &file), 0);
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, images[i].offset,
							   &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		s.vol = vol;
		if (!refs_upcase_load(vol, &upcase))
			s.upcase = upcase;
		vol->pc.seen = page_seen;
		vol->pc.seen_ctx = &s;
		/* every global table, with the container map for the virtual ones */
		for (g = 0; g < vol->ck.nroots; g++) {
			const struct refs_global_root *gr = &vol->ck.groots[g];
			struct refs_tree t = {
				.pc = &vol->pc, .cmap = gr->real ? NULL : &vol->cmap,
				.root = &vol->ck.roots[g], .table_id = gr->table_id,
			};

			if (!vol->ck.roots[g].lcn[0])
				continue;
			(void)refs_tree_iter(&t, skip_row, NULL, NULL);
		}
		/* and every directory table, from the root directory down */
		if (!refs_ns_open(vol, &ns)) {
			d.id[d.n++] = REFS_NS_ROOT;
			for (k = 0; k < d.n; k++)
				(void)refs_ns_list(ns, d.id[k], 0, add_dir, &d);
			refs_ns_close(ns);
		}
		vol->pc.seen = NULL;
		printf("        # 3.%u %uK: %u pages, %u inner, %u roots, %llu rows, %u dirs\n",
		       images[i].minor, images[i].cluster_size / 1024, s.pages,
		       s.inner, s.roots, (unsigned long long)s.rows, d.n);
		printf("        # dead rows: %u pages, %llu rows, %llu bytes, %u delta, %u comp\n",
		       s.with_dead, (unsigned long long)s.dead_rows,
		       (unsigned long long)s.dead_bytes, s.delta_keys, s.refused);
		printf("        # %llu rows laid out as Windows; 0x04 off %u; high bits off %u\n",
		       (unsigned long long)s.layout_rows, s.stale_prop2,
		       s.high_bits);
		printf("        # %u embedded roots, %llu rows, %llu 0x39 rows, %u differ\n",
		       s.emb_roots, (unsigned long long)s.emb_rows,
		       (unsigned long long)s.inkey_rows, s.emb_bad);
		KUNIT_EXPECT_GT(test, s.pages, 0);
		KUNIT_EXPECT_EQ(test, s.bad_chk, 0);
		KUNIT_EXPECT_EQ(test, s.bad_load, 0);
		KUNIT_EXPECT_EQ(test, s.bad_rows, 0);
		KUNIT_EXPECT_EQ(test, s.bad_emit, 0);
		KUNIT_EXPECT_EQ(test, s.bad_flags, 0);
		KUNIT_EXPECT_EQ(test, s.bad_layout, 0);
		KUNIT_EXPECT_EQ(test, s.emb_bad, 0);
		/*
		 * the embedded flag and the 0x39 form of F-BTREE-067 exist on
		 * 3.7 and 3.14 only (F-BTREE-047)
		 */
		if (images[i].minor >= 7) {
			KUNIT_EXPECT_GT(test, s.emb_roots, 0);
			KUNIT_EXPECT_GT(test, s.emb_rows, 0);
			KUNIT_EXPECT_GT(test, s.inkey_rows, 0);
		} else {
			KUNIT_EXPECT_EQ(test, s.inkey_rows, 0);
		}
		/* no page may be skipped: the writer reads every Windows page */
		KUNIT_EXPECT_EQ(test, s.refused, 0);
		KUNIT_EXPECT_GT(test, s.layout_rows, 0);
		total_pages += s.pages;
		total_bad += s.emb_bad + s.bad_chk + s.bad_load + s.bad_rows + s.bad_emit +
			     s.bad_flags + s.bad_layout + s.refused;
		done++;
		free(d.id);
		refs_free(upcase);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %u images, %u pages, %u problems\n", done, total_pages,
	       total_bad);
	if (!done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 image in the list");
}

static struct kunit_case refs_wnode_grid_test_cases[] = {
	KUNIT_CASE(lab_wnode_pages),
	{}
};

static struct kunit_suite refs_wnode_grid_test_suite = {
	.name = "refs_wnode_grid",
	.test_cases = refs_wnode_grid_test_cases,
};

kunit_test_suite(refs_wnode_grid_test_suite);
