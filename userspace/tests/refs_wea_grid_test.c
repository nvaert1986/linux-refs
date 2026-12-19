// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wea_grid_test.c - the EA list writer against Windows' own EA lists
 * (spec 050 T006, T007): on the EA images of EXP-087, EXP-096 and EXP-103
 * (REFS_EA_DIR, the folder with exp087_after.raw and the others; skipped
 * without it) every file and folder with EAs has its list parsed by the
 * reader, loaded into the writer's list, encoded and cut into rows again:
 * the rows must equal Windows' 0xD0 and 0xE0 rows in key, value and row
 * flags, and the standard information's +0x50 the packed size
 * (F-REC-020). The rows are cut with the list zero-padded to 8 bytes in
 * its value, as every Windows value has it (F-FEAT-054; this test was the
 * evidence filed with gap E-5). Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_ea.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wea.h"

#define GR_ROWS		48
#define GR_DIRS		4096

struct grow {
	u8 key[64];
	u16 klen;
	u8 *val;
	u32 vlen;
	u16 flags;
};

struct gwalk {
	struct kunit *test;
	struct refs_volume *vol;
	struct refs_ns *ns;
	u64 dirs[GR_DIRS];
	u32 ndirs;
	u32 entries;
	u32 with_ea;
	u32 rows;
	u32 bad;
	u32 bad_si;
	u32 nr;
	struct grow r[GR_ROWS];
};

static int grow_cb(void *ctx, const struct refs_row *row)
{
	struct gwalk *w = ctx;
	const u8 *lk = row->key + 8;
	struct grow *g;

	if (row->key_len != 16 || refs_le16(lk) != 1 ||
	    refs_le16(lk + 2) != 0x8000 ||
	    (refs_le16(lk + 4) != 0xD0 && refs_le16(lk + 4) != 0xE0))
		return 0;
	if (w->nr >= GR_ROWS)
		return -E2BIG;
	g = &w->r[w->nr];
	memcpy(g->key, row->key, row->key_len);
	g->klen = row->key_len;
	g->val = malloc(row->val_len ? row->val_len : 1);
	if (!g->val)
		return -ENOMEM;
	memcpy(g->val, row->val, row->val_len);
	g->vlen = row->val_len;
	g->flags = row->flags;
	w->nr++;
	return 0;
}

static void grows_free(struct gwalk *w)
{
	u32 i;

	for (i = 0; i < w->nr; i++)
		free(w->r[i].val);
	w->nr = 0;
}

/* One entry: Windows' rows against ours */
static void check_entry(struct gwalk *w, const struct refs_entry *e)
{
	struct refs_tree t = {};
	struct refs_recval rv;
	struct refs_ea_set set;
	struct refs_wea_list l;
	struct refs_row rows[GR_ROWS];
	u8 info[REFS_WEA_INFO_LEN], *list = NULL, *buf = NULL;
	u32 llen, blen, nr, n = 0, i, tail;
	bool same;

	if (refs_ns_record(w->ns, e, &rv))
		return;
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.table_id = rv.holder;
	t.emb = rv.val;
	t.emb_len = rv.len;
	w->nr = 0;
	if (refs_tree_iter(&t, grow_cb, w, NULL) < 0 || !w->nr)
		goto out;
	w->with_ea++;
	w->rows += w->nr;
	if (refs_ea_read_rec(w->vol, &rv, &set)) {
		w->bad++;
		goto out;
	}
	if (refs_le32(rv.val + 0x28 + 0x50) != set.packed ||
	    !(refs_le32(rv.val + 0x28 + 0x20) & 0x40000))
		w->bad_si++;
	same = !refs_wea_load(&l, &set);
	refs_ea_free(&set);
	if (!same) {
		w->bad++;
		goto out;
	}
	llen = refs_wea_list_len(&l);
	list = malloc(llen);
	tail = refs_wea_tail(llen, 8);
	blen = refs_wea_rows_buf(&w->vol->vbr, llen, tail, &nr);
	buf = malloc(blen);
	same = list && buf && nr <= GR_ROWS &&
	       !refs_wea_encode(&l, info, list, llen, &llen) &&
	       !refs_wea_rows(&w->vol->vbr, info, list, llen, tail, rows,
			      GR_ROWS, &n, buf, blen) && n == w->nr;
	for (i = 0; same && i < n; i++)
		same = rows[i].key_len == w->r[i].klen &&
		       !memcmp(rows[i].key, w->r[i].key, w->r[i].klen) &&
		       rows[i].val_len == w->r[i].vlen &&
		       !memcmp(rows[i].val, w->r[i].val, w->r[i].vlen) &&
		       !w->r[i].flags;
	if (!same) {
		w->bad++;
		if (getenv("WEA_DEBUG"))
			fprintf(stderr, "wea grid: rows differ (%u ours, %u Windows')\n",
				n, w->nr);
		for (i = 0; getenv("WEA_DEBUG") && i < n && i < w->nr; i++)
			fprintf(stderr, "  row %u: key %s, length %u/%u, flags %x\n",
				i, memcmp(rows[i].key, w->r[i].key, 16) ?
				"differs" : "same", rows[i].val_len,
				w->r[i].vlen, w->r[i].flags);
	}
	refs_wea_free(&l);
out:
	free(list);
	free(buf);
	grows_free(w);
	refs_recval_free(&rv);
}

static int entry_cb(void *ctx, const struct refs_entry *e)
{
	struct gwalk *w = ctx;

	w->entries++;
	if (e->is_dir && w->ndirs < GR_DIRS)
		w->dirs[w->ndirs++] = e->dir_id;
	check_entry(w, e);
	return 0;
}

static void wea_grid(struct kunit *test)
{
	static const char *const imgs[] = {
		"exp087_before", "exp087_after", "exp096_before",
		"exp096_after", "exp103_before", "exp103_after",
	};
	const char *dir = getenv("REFS_EA_DIR");
	struct gwalk *w;
	u32 i, done = 0, total_ea = 0;

	if (!dir)
		kunit_skip(test, "REFS_EA_DIR not set");
	w = calloc(1, sizeof(*w));
	KUNIT_ASSERT_NOT_NULL(test, w);
	for (i = 0; i < ARRAY_SIZE(imgs); i++) {
		struct refs_dev *dev = NULL;
		char path[4096];
		u32 k;

		snprintf(path, sizeof(path), "%s/%s.raw", dir, imgs[i]);
		if (access(path, R_OK))
			continue;
		memset(w, 0, sizeof(*w));
		w->test = test;
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &w->vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(w->vol, &w->ns), 0);
		w->dirs[w->ndirs++] = REFS_NS_ROOT;
		for (k = 0; k < w->ndirs; k++)
			KUNIT_EXPECT_EQ(test, refs_ns_list(w->ns, w->dirs[k], 0,
							   entry_cb, w), 0);
		printf("# wea grid: %s: %u entries, %u with EAs, %u rows, %u differ, %u SI\n",
		       imgs[i], w->entries, w->with_ea, w->rows, w->bad,
		       w->bad_si);
		KUNIT_EXPECT_EQ(test, w->bad, 0);
		KUNIT_EXPECT_EQ(test, w->bad_si, 0);
		total_ea += w->with_ea;
		refs_ns_close(w->ns);
		refs_volume_close(w->vol);
		refs_dev_put(dev);
		done++;
	}
	free(w);
	if (!done)
		kunit_skip(test, "no EA images in REFS_EA_DIR");
	KUNIT_EXPECT_GT(test, total_ea, 0);
}

static struct kunit_case refs_wea_grid_cases[] = {
	KUNIT_CASE(wea_grid),
	{}
};

static struct kunit_suite refs_wea_grid_suite = {
	.name = "refs_wea_grid",
	.test_cases = refs_wea_grid_cases,
};

kunit_test_suite(refs_wea_grid_suite);
