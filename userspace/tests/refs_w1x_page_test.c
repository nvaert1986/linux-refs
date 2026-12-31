// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_page_test.c - KUnit-style tests of the page and node form of ReFS
 * 1.1 and 1.2 (spec 057 T022 (a), T114 (a)): every tree page and every index
 * root in a row value of a volume is loaded into a node, written again and
 * compared with the original, byte for byte. Userspace only.
 *
 * What a node does not keep, and the writer writes in its own way, is taken
 * out of the original first (canon()): the place of the rows in the row area
 * (the key index gives the order), rows no key index entry names, and what is
 * left in the free space. The rows themselves, header, index roots, key
 * index, counters, table-specific area and the second index root, with the
 * leaves of one of level 1 (T116), are compared whole. A page without those
 * three things must come out as it was, checksum included.
 *
 * Two more forms are counted ("odd"), seen on no cache image: a row longer
 * than its parts (one inner row in 132 captures), and an embedded root of
 * level 0 that does count its one row at +0x20 (one stream table, in two
 * captures), where the writer writes 0 (FR-014).
 *
 * The allocator of the same volumes (T031 (a)): the three tables are loaded,
 * every second index root is held against them, each table in turn takes a
 * page, gives all its pages back and is undone, and then every row must be
 * written as it is on disk.
 *
 * The records and extent rows of the same volumes: every field of a record is
 * where refs_wrec_get_si() looks for it, held against the reader and the
 * folder the record is in (T041), and every extent row and stream summary is
 * decoded and written again to the same bytes (T043).
 *
 * The volumes: the builder's of 1.1 and 1.2, and with
 * REFS_STRICT_V1X_IMAGES="FILE@OFFSET:..." in the environment (as for
 * refs_strict_v1x_test.c) copies of Windows-made ones, only read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_le.h"
#include "refs_user.h"
#include "refs_record.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_w1x_ext.h"
#include "refs_wbulk.h"
#include "refs_wext.h"
#include "refs_wnode.h"
#include "refs_wrec.h"
#include "refs_wver.h"
#include "tests/refs_build.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define EMB_MAX		1040

struct tally {
	struct kunit *test;
	struct refs_volume *vol;
	const char *name;
	u32 pages, page_exact;	/* tree pages, those equal without canon() */
	u32 values, value_exact;	/* index roots in row values */
	u32 own, own_deep;	/* second index roots, those of level 1 */
	u32 leaves;		/* the pages of these */
	struct refs_w1x_alloc al;
	u32 arows;		/* rows of the allocator tables */
	u32 recs, sums, exts, sparse, shortv;	/* records, stream tables */
	u32 loose;		/* stream tables that are not enforced */
	u32 odd;
	u32 bad;
};

/*
 * The table whose index root is at @o[root]: its rows in key index order
 * without gaps, no dead rows, zeros in the free space. Returns the end of the
 * key index.
 */
static u32 canon_table(struct tally *t, u8 *c, const u8 *o, u32 root)
{
	u32 ih = root + refs_le32(o + root), i, off = 0x20;
	u32 ks = refs_le32(o + ih + 0x10), n = refs_le32(o + ih + 0x14);
	u32 end = refs_le32(o + ih + 0x18);

	memset(c + ih + 0x20, 0, end - 0x20);
	for (i = 0; i < n; i++) {
		const u8 *r = o + ih + refs_le32(o + ih + ks + 4 * i);
		u32 ke = refs_le16(r + 4) + refs_le16(r + 6);
		u32 size = refs_le16(r + 10) + refs_le32(r + 12);

		size = ((size > ke ? size : ke) + 7) & ~7U;
		t->odd += size != refs_le32(r);
		memcpy(c + ih + off, r, size);
		refs_put_le32(c + ih + off, size);
		refs_put_le32(c + ih + end - 4 * (n - i), off);
		off += size;
	}
	refs_put_le32(c + ih + 0x04, off);
	refs_put_le32(c + ih + 0x08, end - 4 * n - off);
	refs_put_le32(c + ih + 0x10, end - 4 * n);
	return ih + end;
}

/* The page or value @o (@len bytes, index root at @root) as a node gives it */
static void canon(struct tally *t, u8 *c, const u8 *o, u32 root, u32 len)
{
	bool is_root = refs_le32(o + root) != 8;
	u32 end;

	memcpy(c, o, len);
	if (!root && !o[refs_le32(o) + 0x0C] && refs_le64(o + 0x20) &&
	    refs_le64(o + 0x20) == refs_le32(o + refs_le32(o) + 0x14)) {
		t->odd++;
		refs_put_le64(c + 0x20, 0);
	}
	end = canon_table(t, c, o, root);
	if (!is_root || (refs_le32(o + root + 8) & 1))
		return;
	t->own++;
	if (o[end + 0x38 + 0x0C]) {	/* level 1: carried as it is */
		t->own_deep++;
		return;
	}
	canon_table(t, c, o, end);
}

static void note_diff(struct tally *t, const char *what, u64 id, const u8 *a,
		      const u8 *b, u32 len)
{
	u32 i;

	for (i = 0; i < len && a[i] == b[i]; i++)
		;
	if (t->bad++ < 10)
		printf("        # w1x page: %s: %s 0x%llx differs at +0x%x (%02x, written %02x)\n",
		       t->name, what, (unsigned long long)id, i,
		       i < len ? a[i] : 0, i < len ? b[i] : 0);
}

static void failed(struct tally *t, const char *what, u64 id, int ret)
{
	if (t->bad++ < 10)
		printf("        # w1x page: %s: %s 0x%llx: %d\n", t->name, what,
		       (unsigned long long)id, ret);
}

static void rebuild(struct tally *t, const struct refs_page *pg,
		    const struct refs_pageref *ref, u32 schema);

/* Leaf @i of @o is written as its page is on disk */
static void own_leaf(struct tally *t, const struct refs_w1x_own *o, u32 i,
		     u64 table)
{
	const struct refs_pageref *ref = &o->leaf[i].ref;
	struct refs_page *pg;
	struct refs_wnode n;
	struct refs_row row;
	u32 k;

	KUNIT_ASSERT_EQ(t->test, refs_page_read(&t->vol->pc, NULL, ref, table, 0,
						&pg), 0);
	rebuild(t, pg, ref, REFS_W1X_OWN_SCHEMA);
	KUNIT_ASSERT_EQ(t->test, refs_w1x_own_leaf_node(o, i, &t->vol->vbr, table,
							&n), 0);
	if (n.nrows != pg->nrows)
		failed(t, "rows of a leaf of table", table, 0);
	for (k = 0; k < pg->nrows && k < n.nrows; k++) {
		refs_page_row(pg, k, &row);
		if (row.val_len != n.rows[k].val_len ||
		    memcmp(row.val, n.rows[k].val, row.val_len))
			note_diff(t, "row of block", ref->lcn[0], row.val,
				  n.rows[k].val, row.val_len);
	}
	refs_wnode_release(&n);
	refs_page_put(pg);
	t->leaves++;
}

/*
 * A second index root against the allocator; one of level 1 is read with its
 * leaves and written again. Then on a copy: one page more, then none, then
 * all of it undone
 */
static void owner(struct tally *t, const struct refs_w1x_own *own, u64 id,
		  u64 table)
{
	u32 mark = refs_w1x_alloc_mark(&t->al), i, k, empty = 0, rows;
	u64 was = t->al.free, block;
	struct refs_w1x_own o;
	int ret = 0;

	KUNIT_ASSERT_EQ(t->test, refs_w1x_own_copy(&o, own), 0);
	if (own->raw) {
		u8 *c = calloc(1, own->len), *w = calloc(1, own->len);

		KUNIT_ASSERT_TRUE(t->test, c && w);
		KUNIT_EXPECT_EQ(t->test, refs_w1x_own_check(own, &t->al), -EINVAL);
		ret = refs_w1x_own_open(&o, &t->vol->pc, table, id != table);
		if (!ret)
			ret = refs_w1x_own_encode(&o, w, o.len, false);
		if (ret)
			failed(t, "leaves of table", id, ret);
		memcpy(c, own->raw, own->len);
		canon_table(t, c, own->raw, 0);
		if (!ret && memcmp(c, w, own->len))
			note_diff(t, "second root of", id, c, w, own->len);
		for (i = 0; i < o.nleaf; i++)
			own_leaf(t, &o, i, table);
		free(c);
		free(w);
	}
	rows = o.n;
	if (!ret)
		ret = refs_w1x_own_check(&o, &t->al);
	if (ret) {
		failed(t, "clusters of table", id, ret);
		refs_w1x_own_release(&o);
		return;
	}
	ret = refs_w1x_own_take(&o, &t->al, &block);
	if (ret)
		failed(t, "a page more for table", id, ret);
	/* a row found without a page, and not used now, stays */
	for (i = 0; i < o.n; i++)
		empty += !o.rows[i].set;
	for (i = 0; i < o.n; i++)
		for (k = 0; k < REFS_W1X_CLUSTER; k++)
			if (o.rows[i].set & (1U << k) &&
			    refs_w1x_own_free(&o, &t->al, o.rows[i].start + k))
				failed(t, "a page less for table", id, 0);
	ret = refs_w1x_own_trim(&o, &t->al);
	if (ret || o.n != empty || t->al.free != was + rows - empty)
		failed(t, "no page for table", id, ret);
	refs_w1x_alloc_undo(&t->al, mark);
	if (t->al.free != was || refs_hold_clusters(&t->al.hold))
		failed(t, "undo of table", id, 0);
	refs_w1x_own_release(&o);
}

static int alloc_row_same(void *ctx, const struct refs_row *row)
{
	static const u32 shift[REFS_W1X_TABS] = { 12, 2, 0 };
	struct tally *t = ctx;
	u32 tab, i;
	u8 *out;

	for (tab = 0; tab < REFS_W1X_TABS; tab++)
		for (i = 0; i < t->al.tab[tab].n; i++) {
			const struct refs_w1x_arow *r = &t->al.tab[tab].rows[i];
			u32 size = refs_w1x_arow_size(r);

			if (r->start != refs_le64(row->val) ||
			    r->bits != refs_le32(row->val + 0x14) ||
			    shift[tab] != refs_le32(row->val + 0x18))
				continue;
			out = malloc(size);
			if (!out)
				return -ENOMEM;
			if (refs_w1x_arow_encode(tab, r, out, size) ||
			    size != row->val_len || memcmp(out, row->val, size))
				failed(t, "allocator row", r->start, 0);
			free(out);
			t->arows++;
			return 0;
		}
	failed(t, "no allocator row", refs_le64(row->val), 0);
	return 0;
}

static void tree(struct tally *t, const struct refs_pageref *ref, u64 table,
		 u32 schema, const u8 *raw);

/* The fields of a record as the reader and its place on the volume give them */
static void rec_fields(struct tally *t, const struct refs_row *row, u64 dir)
{
	const u8 key = refs_wver_key(&t->vol->vbr);
	const bool own = refs_le16(row->key) == 0x10;
	struct refs_record r;
	u64 v[REFS_WREC_F_COUNT] = {};
	u32 f;

	if (refs_record_parse_ex(row->val, row->val_len, own ? REFS_REC_DIR :
				 REFS_REC_FILE, true, &r)) {
		failed(t, "record in table", dir, 0);
		return;
	}
	for (f = 0; f < REFS_WREC_F_COUNT; f++)
		if (refs_wrec_get_si(key, row->val, row->val_len, f, &v[f]) &&
		    f != REFS_WREC_F_ORIG_NUMBER && f != REFS_WREC_F_ORIG_DIR &&
		    f != REFS_WREC_F_STREAM_ID)
			failed(t, "record field", f, 0);
	t->recs++;
	if (v[REFS_WREC_F_CTIME] != r.t.creation ||
	    v[REFS_WREC_F_WTIME] != r.t.write ||
	    v[REFS_WREC_F_CHTIME] != r.t.change ||
	    v[REFS_WREC_F_ATIME] != r.t.access ||
	    v[REFS_WREC_F_ATTR] != r.attributes_raw ||
	    v[REFS_WREC_F_FLAGS] != r.flags_raw ||
	    v[REFS_WREC_F_SIZE] != r.size ||
	    v[REFS_WREC_F_ALLOC] != r.alloc_size ||
	    v[REFS_WREC_F_REPARSE] != r.reparse_tag ||
	    v[REFS_WREC_F_LINKS] != r.link_count || r.link_count != 1)
		failed(t, "record fields in table", dir, 0);
	/* a file's number is not 0, a folder has a counter from 1 on */
	if (own ? (v[REFS_WREC_F_HOME] != dir || v[REFS_WREC_F_NUMBER] ||
		   !v[REFS_WREC_F_COUNTER]) :
		  (!v[REFS_WREC_F_HOME] || !v[REFS_WREC_F_NUMBER] ||
		   v[REFS_WREC_F_COUNTER]))
		failed(t, "record numbers in table", dir, 0);
	/* the reference of a descriptor: a hash, then 1 (F-V1X-046 (b)) */
	if (v[REFS_WREC_F_SEC] && v[REFS_WREC_F_SEC] >> 32 != 1)
		failed(t, "security reference in table", dir, 0);
}

/* A stream table's summary, written again */
static void sum_same(struct tally *t, const u8 *val, u32 len, u64 table)
{
	struct refs_w1x_sum s;
	u8 c[EMB_MAX];
	int ret = refs_w1x_sum_get(val, len, &s);

	/* checksums not enforced: refused (FR-053), one file of two images */
	if (ret == -EOPNOTSUPP && refs_le32(val + 8) & 2) {
		t->loose++;
		return;
	}
	if (ret) {
		failed(t, "summary in table", table, ret);
		return;
	}
	memcpy(c, val, len);
	memset(c + 0x28, 0xEE, 4);
	memset(c + 0x34, 0xEE, 0x20);
	ret = refs_w1x_sum_put(c, len, &s);
	if (ret || memcmp(c, val, len))
		failed(t, "summary written in table", table, ret);
	t->sums++;
	t->sparse += s.sparse;
	t->shortv += s.vdl < s.size;
}

/* An extent row, decoded and written again */
static void ext_same(struct tally *t, const struct refs_row *row, u64 table)
{
	struct refs_wext_geom g;
	struct refs_wext e;
	u8 *c = malloc(0xFFFF);
	u32 len = 0;
	int ret = refs_wext_geom_get(&t->vol->vbr, &g);

	KUNIT_ASSERT_NOT_NULL(t->test, c);
	if (!ret)
		ret = refs_wext_row_parse(&g, row->val, row->val_len, &e);
	if (!ret)
		ret = refs_wext_row_build(&g, &e, c, 0xFFFF, &len);
	if (ret || len != row->val_len || memcmp(c, row->val, len) ||
	    row->key_len != 16 || memcmp(c, row->key, 16) || row->flags)
		failed(t, "extent row in table", table, ret);
	t->exts++;
	free(c);
}

/* An index root in the value of a row: written again, then its pages */
static void emb_root(struct tally *t, const u8 *val, u32 len, u64 table)
{
	struct refs_wnode n = {}, copy = {};
	u8 c[EMB_MAX], out[EMB_MAX];
	struct refs_page *pg;
	u32 outlen = 0, i;
	int ret;

	pg = refs_zalloc(sizeof(*pg));
	KUNIT_ASSERT_NOT_NULL(t->test, pg);
	ret = refs_node_embedded(pg, val, len, table, REFS_PAGE_V1X);
	if (!ret)
		ret = refs_wnode_load(&n, &t->vol->vbr, pg, pg->schema, NULL,
				      NULL);
	if (!ret)
		ret = refs_wnode_clone(&copy, &n);
	if (!ret)
		ret = refs_wnode_emit_emb(&copy, out, sizeof(out), &outlen);
	if (n.own)
		owner(t, n.own, table, table);
	t->values++;
	if (ret || outlen != len) {
		failed(t, "value in table", table, ret);
	} else {
		canon(t, c, val, 0, len);
		if (memcmp(c, out, len))
			note_diff(t, "value in table", table, c, out, len);
		t->value_exact += !memcmp(val, out, len);
	}
	for (i = 0; !ret && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		if (!pg->level && pg->schema == REFS_SCHEMA_STREAM_120)
			ext_same(t, &row, table);
		if (!pg->level && row.val_len == 352 &&
		    refs_le32(row.val) == 0x88 &&
		    refs_le32(row.val + 0x0C) == REFS_SCHEMA_STREAM_120) {
			sum_same(t, row.val, row.val_len, table);
			emb_root(t, row.val, row.val_len, table);
		}
		if (!pg->level)
			continue;
		ret = refs_pageref_parse(row.val, row.val_len, REFS_V1X_REF_SIZE,
					 0, &ref);
		if (ret)
			failed(t, "reference in table", table, ret);
		else
			tree(t, &ref, table, pg->schema, row.val);
	}
	refs_wnode_release(&n);
	refs_wnode_release(&copy);
	refs_page_put(pg);
}

/* One page: load, copy, write, compare */
static void rebuild(struct tally *t, const struct refs_page *pg,
		    const struct refs_pageref *ref, u32 schema)
{
	struct refs_wnode n = {}, copy = {};
	struct refs_wpage_args a;
	struct refs_wpage wp = {};
	u8 *c = malloc(BS);
	int ret;

	KUNIT_ASSERT_NOT_NULL(t->test, c);
	t->pages++;
	ret = refs_wnode_load(&n, &t->vol->vbr, pg, schema, NULL, NULL);
	if (!ret)
		ret = refs_wnode_clone(&copy, &n);
	if (!ret) {
		refs_wnode_args(&copy, &a);
		a.lcns = ref->lcn;
		a.clock = refs_le64(pg->data + REFS_V1X_HDR_CLOCK_OFF);
		ret = refs_wpage_init(&wp, &a);
	}
	if (!ret)
		ret = refs_wnode_emit(&copy, &wp);
	if (!ret)
		ret = refs_wpage_seal(&wp);
	if (n.own)
		owner(t, n.own, ref->lcn[0], pg->table_id);
	if (ret) {
		failed(t, "block", ref->lcn[0], ret);
	} else {
		canon(t, c, pg->data, 0x30, BS);
		if (memcmp(c, wp.data, BS))
			note_diff(t, "block", ref->lcn[0], c, wp.data, BS);
		if (!memcmp(pg->data, wp.data, BS)) {
			t->page_exact++;
			if (wp.ref.digest != ref->digest)
				failed(t, "checksum of block", ref->lcn[0], 0);
		}
	}
	refs_wpage_free(&wp);
	refs_wnode_release(&n);
	refs_wnode_release(&copy);
	free(c);
}

/*
 * A page and all below it. @schema is the tree's, or 0 for its root page;
 * @raw is the reference as it is on disk
 */
static void tree(struct tally *t, const struct refs_pageref *ref, u64 table,
		 u32 schema, const u8 *raw)
{
	u8 put[REFS_V1X_REF_SIZE];
	struct refs_page *pg;
	u32 i;
	int ret;

	ret = refs_pageref_put_v1x(put, ref);
	if (ret || memcmp(put, raw, sizeof(put)))
		failed(t, "reference to block", ref->lcn[0], ret);
	ret = refs_page_read(&t->vol->pc, NULL, ref, table,
			     schema ? 0 : REFS_PAGE_ROOT, &pg);
	if (ret) {
		failed(t, "read of block", ref->lcn[0], ret);
		return;
	}
	if (pg->root)
		schema = pg->schema;
	rebuild(t, pg, ref, schema);
	for (i = 0; i < pg->nrows; i++) {
		struct refs_pageref below;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		if (pg->level) {
			ret = refs_pageref_parse(row.val, row.val_len,
						 REFS_V1X_REF_SIZE, 0, &below);
			if (ret)
				failed(t, "reference in table", table, ret);
			else
				tree(t, &below, table, schema, row.val);
		} else if (row.val_len == EMB_MAX && refs_le32(row.val) == 0xA8 &&
			   refs_le32(row.val + 0x0C) == REFS_SCHEMA_REC_V1X) {
			rec_fields(t, &row, table);
			emb_root(t, row.val, row.val_len, table);
		} else if (schema == REFS_SCHEMA_STREAM_120) {
			ext_same(t, &row, table);
		} else if (table == 2) {
			/* an object: its tree */
			ret = refs_pageref_parse(row.val, row.val_len,
						 REFS_V1X_REF_SIZE, 0, &below);
			if (ret)
				failed(t, "object row", i, ret);
			else
				tree(t, &below, refs_le64(row.key + 8), 0,
				     row.val);
		}
	}
	refs_page_put(pg);
}

static void one_volume(struct kunit *test, struct refs_dev *dev, const char *name)
{
	static const u64 ids[6] = { 2, 0x0E, 0x0D, 0x0C, 1, 3 };
	struct tally t = { .test = test, .name = name };
	struct refs_open_opts opts = {};
	u8 raw[REFS_V1X_REF_SIZE];
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &opts, &t.vol), 0);
	KUNIT_ASSERT_TRUE(test, t.vol->vbr.v1x);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&t.al, t.vol), 0);
	for (i = 0; i < 6; i++) {
		/* the checkpoint's own reference is the other tests' matter */
		KUNIT_ASSERT_EQ(test, refs_pageref_put_v1x(raw, &t.vol->ck.roots[i]),
				0);
		tree(&t, &t.vol->ck.roots[i], ids[i], 0, raw);
	}
	printf("        # w1x page: %s: %u pages (%u as they were), %u values (%u),", name,
	       t.pages, t.page_exact, t.values, t.value_exact);
	printf(" %u second roots (%u of level 1, %u leaves), %u odd\n", t.own,
	       t.own_deep, t.leaves, t.odd);
	printf("        # w1x page: %s: %u records, %u stream tables (%u sparse,",
	       name, t.recs, t.sums, t.sparse);
	printf(" %u not written to the end), %u not enforced, %u extents\n",
	       t.shortv, t.loose, t.exts);
	for (i = 0; i < REFS_W1X_TABS; i++) {
		struct refs_tree tr = { .pc = &t.vol->pc,
					.root = &t.vol->ck.roots[1 + i],
					.table_id = ids[1 + i] };

		KUNIT_EXPECT_EQ(test, refs_tree_iter(&tr, alloc_row_same, &t, NULL),
				0);
	}
	printf("        # w1x page: %s: %u allocator rows, %llu clusters free\n", name,
	       t.arows, (unsigned long long)t.al.free);
	KUNIT_EXPECT_EQ(test, t.arows, t.al.tab[0].n + t.al.tab[1].n + t.al.tab[2].n);
	refs_w1x_alloc_release(&t.al);
	KUNIT_EXPECT_EQ(test, t.bad, 0);
	KUNIT_EXPECT_GE(test, t.pages, 10);
	KUNIT_EXPECT_GT(test, t.values, 5);
	KUNIT_EXPECT_GT(test, t.own, 5);
	KUNIT_EXPECT_GT(test, t.recs, 3);
	KUNIT_EXPECT_GT(test, t.sums, 1);
	KUNIT_EXPECT_GT(test, t.exts, 1);
	refs_volume_close(t.vol);
}

/* The builder's volumes; every page of them is as a node writes it */
static void w1x_rebuild_built(struct kunit *test)
{
	struct refs_dev *dev;
	char name[16];
	u64 bytes;
	u8 minor;
	u8 *img;

	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_MORE, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
		refs_free(img);
		snprintf(name, sizeof(name), "builder 1.%u", minor);
		one_volume(test, dev, name);
		refs_dev_put(dev);
	}
}

/* Windows' own, when the environment names them */
static void w1x_rebuild_windows(struct kunit *test)
{
	const char *env = getenv("REFS_STRICT_V1X_IMAGES");
	char *list = env ? strdup(env) : NULL, *one, *save = NULL, *at;
	struct refs_dev *file, *dev;

	for (one = list ? strtok_r(list, ":", &save) : NULL; one;
	     one = strtok_r(NULL, ":", &save)) {
		at = strrchr(one, '@');
		if (at)
			*at++ = 0;
		KUNIT_ASSERT_EQ(test, refs_filedev_open(one, &file), 0);
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, at ? strtoull(at, NULL, 0) : 0,
							   &dev), 0);
		at = strrchr(one, '/');
		one_volume(test, dev, at ? at + 1 : one);
		refs_dev_put(dev);
	}
	free(list);
}

static struct kunit_case refs_w1x_page_test_cases[] = {
	KUNIT_CASE(w1x_rebuild_built),
	KUNIT_CASE(w1x_rebuild_windows),
	{}
};

static struct kunit_suite refs_w1x_page_test_suite = {
	.name = "refs_w1x_page",
	.test_cases = refs_w1x_page_test_cases,
};

kunit_test_suite(refs_w1x_page_test_suite);
