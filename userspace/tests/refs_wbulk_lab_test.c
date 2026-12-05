// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wbulk_lab_test.c - the embedded root builder against the embedded
 * roots of Windows images (spec 032 T033, T034, F-WR-095). Userspace only.
 * The image list comes from REFS_LAB_LIST (tests/lab/itest-images.sh);
 * without it the case is skipped. The images are only read.
 *
 * For every image of 3.4, 3.7 and 3.14 the records of the root directory and
 * of the system object 0x520 (the roots a new volume has, F-WR-069), and
 * every embedded root inside them (the data stream tables), are read; each
 * is built again by refs_wbulk_embedded() from its own schema, area, volume
 * value and rows, and the result must have the size Windows gave it, the
 * same index root and area, the same node and index header values (flags,
 * counters, key index at the end of the value) and the same rows. The row
 * order inside the row area and the bytes of the free gap are not compared
 * (Windows leaves the gap as it was; the rows are in key order here). The
 * Windows images are expected values here and never feed shipped code.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_wbulk.h"

#define MAX_IMAGES	32
#define MAX_ROWS	64

struct image {
	char path[4096];
	u64 offset;
	unsigned int minor;
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16], ds[32], r1[4096], r2[4096];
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

		r1[0] = 0;
		r2[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s", im->path,
			   &off, ver, &cs, ds, r1, r2) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2) {
			im->offset = off;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

struct stats {
	struct kunit *test;
	const struct refs_vbr *v;
	u32 roots, same, nested, skipped;
	u32 r16[4][3];
};

static bool plausible(const u8 *val, u32 len)
{
	return len >= 0xF8 && refs_le16(val + 4) == 0x28 &&
	       refs_le32(val) > 0x30 && refs_le32(val) < 0x300;
}

/* 0 file record, 1 directory record, 2 stream table */
static int kind_of(u32 schema)
{
	switch (schema) {
	case 0x180:
	case 0x1c0:
	case 0x1e0:
		return 0;
	case 0x190:
	case 0x1d0:
	case 0x1f0:
		return 1;
	}
	return 2;
}

static void rebuild(struct stats *st, const u8 *val, u32 len, int depth);

/* One embedded root: build again, compare, descend into its rows */
static void rebuild(struct stats *st, const u8 *val, u32 len, int depth)
{
	struct refs_page *pg = refs_zalloc(sizeof(*pg)), *mine;
	struct refs_wbulk a = {};
	struct refs_row rows[MAX_ROWS];
	u8 *out = refs_alloc(REFS_WBULK_EMB_MAX);
	u32 i, olen = 0, tsa_len;
	bool ok;
	int ret;

	KUNIT_ASSERT_TRUE(st->test, pg && out);
	if (refs_node_embedded(pg, val, len, 0, 0)) {
		st->skipped++;
		goto out;
	}
	if (pg->nrows > MAX_ROWS || pg->level) {
		st->skipped++;
		goto out;
	}
	tsa_len = pg->ihdr - 0x28;
	a.v = st->v;
	a.schema = pg->schema;
	a.tsa = val + 0x28;
	a.tsa_len = tsa_len;
	a.vol_value = refs_le16(val + 0x14);
	a.root16 = refs_le16(val + 0x16);
	st->r16[a.root16 & 3][kind_of(pg->schema)]++;
	for (i = 0; i < pg->nrows; i++)
		refs_page_row(pg, i, &rows[i]);
	ret = refs_wbulk_embedded(&a, rows, pg->nrows, out, REFS_WBULK_EMB_MAX,
				  &olen);
	if (ret) {
		printf("        # depth %d schema 0x%x len %u: not rebuilt (%d)\n",
		       depth, pg->schema, len, ret);
		KUNIT_EXPECT_EQ(st->test, ret, 0);
		goto out;
	}
	st->roots++;
	mine = refs_zalloc(sizeof(*mine));
	KUNIT_ASSERT_NOT_NULL(st->test, mine);
	ok = olen == len && !refs_node_embedded(mine, out, olen, 0, 0) &&
	     mine->schema == pg->schema && mine->nrows == pg->nrows &&
	     mine->node_flags == pg->node_flags && mine->ihdr == pg->ihdr &&
	     mine->kidx == pg->kidx && mine->level == pg->level &&
	     mine->pages_below == pg->pages_below &&
	     mine->tree_rows == pg->tree_rows &&
	     !memcmp(out, val, pg->ihdr) &&
	     refs_le32(out + pg->ihdr + 0x08) == refs_le32(val + pg->ihdr + 0x08);
	for (i = 0; ok && i < pg->nrows; i++) {
		struct refs_row r;

		refs_page_row(mine, i, &r);
		ok = r.key_len == rows[i].key_len && r.val_len == rows[i].val_len &&
		     r.flags == rows[i].flags &&
		     !memcmp(r.key, rows[i].key, r.key_len) &&
		     !memcmp(r.val, rows[i].val, r.val_len);
	}
	if (ok) {
		st->same++;
	} else {
		printf("        # depth %d schema 0x%x: len %u built %u, rows %u/%u, flags %x/%x\n",
		       depth, pg->schema, len, olen, pg->nrows, mine->nrows,
		       pg->node_flags, mine->node_flags);
		for (i = 0; i < pg->ihdr && i < olen; i++)
			if (out[i] != val[i]) {
				printf("        #   iroot byte 0x%x: built 0x%02x, found 0x%02x\n",
				       i, out[i], val[i]);
				break;
			}
		printf("        #   free %u/%u kidx %u/%u ihdr %u/%u\n",
		       refs_le32(out + pg->ihdr + 8), refs_le32(val + pg->ihdr + 8),
		       mine->kidx, pg->kidx, mine->ihdr, pg->ihdr);
		KUNIT_EXPECT_TRUE(st->test, ok);
	}
	refs_page_put(mine);
	/* nested roots: the rows that are embedded roots themselves */
	for (i = 0; i < pg->nrows; i++) {
		if (rows[i].flags & REFS_ROW_FLAG_EMBEDDED ||
		    plausible(rows[i].val, rows[i].val_len)) {
			st->nested++;
			rebuild(st, rows[i].val, rows[i].val_len, depth + 1);
		}
	}
out:
	refs_page_put(pg);
	refs_free(out);
}

static int row_cb(void *ctx, const struct refs_row *row)
{
	struct stats *st = ctx;

	if (row->key_len >= 4 && plausible(row->val, row->val_len) &&
	    (refs_le16(row->key) == 0x10 ||
	     (refs_le16(row->key) == 0x30 && refs_le16(row->key + 2) == 1)))
		rebuild(st, row->val, row->val_len, 0);
	return 0;
}

static void lab_embedded_rebuild(struct kunit *test)
{
	static const u64 objs[] = { 0x600, 0x520 };
	struct stats tot = { .test = test };
	int im;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (im = 0; im < nimages; im++) {
		struct refs_dev *file = NULL, *slice = NULL;
		struct refs_volume *vol = NULL;
		struct refs_ns *ns = NULL;
		struct stats st = { .test = test };
		u32 o;

		if (images[im].minor != 4 && images[im].minor != 7 &&
		    images[im].minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, refs_filedev_open(images[im].path, &file), 0);
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, images[im].offset,
							   &slice), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(slice, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		st.v = &vol->vbr;
		for (o = 0; o < ARRAY_SIZE(objs); o++) {
			struct refs_object obj;
			struct refs_tree t = {};

			if (refs_obj_lookup(vol, objs[o], &obj))
				continue;
			t.pc = &vol->pc;
			t.cmap = &vol->cmap;
			t.root = &obj.root;
			t.table_id = objs[o];
			t.cmp = refs_ns_key_cmp;
			t.cmp_ctx = ns->upcase;
			KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, row_cb, &st, NULL), 0);
		}
		tot.roots += st.roots;
		tot.same += st.same;
		tot.nested += st.nested;
		tot.skipped += st.skipped;
		for (o = 0; o < 4; o++) {
			u32 k;

			for (k = 0; k < 3; k++)
				tot.r16[o][k] += st.r16[o][k];
		}
		refs_ns_close(ns);
		refs_volume_close(vol);
		refs_dev_put(slice);
	}
	for (im = 0; im < 4; im++)
		printf("        # index root +0x16 = %d: files %u, dirs %u, streams %u\n",
		       im, tot.r16[im][0], tot.r16[im][1], tot.r16[im][2]);
	printf("        # %u embedded roots rebuilt, %u equal, %u nested, %u skipped\n",
	       tot.roots, tot.same, tot.nested, tot.skipped);
	if (!tot.roots)
		kunit_skip(test, "no embedded root found");
	KUNIT_EXPECT_EQ(test, tot.same, tot.roots);
}

static struct kunit_case refs_wbulk_lab_test_cases[] = {
	KUNIT_CASE(lab_embedded_rebuild),
	{}
};

static struct kunit_suite refs_wbulk_lab_test_suite = {
	.name = "refs_wbulk_lab",
	.test_cases = refs_wbulk_lab_test_cases,
};

kunit_test_suite(refs_wbulk_lab_test_suite);
