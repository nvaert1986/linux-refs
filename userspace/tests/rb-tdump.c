// SPDX-License-Identifier: GPL-2.0-only
/*
 * rb-tdump.c - test helper for spec 047 T029: the structure of a volume as
 * lines of text, for comparing a mkfs.refs volume with a Windows format
 * capture of the same version, size and cluster size (tests/mkfs/
 * compare-old.sh). Read-only. Prints the VBR fields, both checkpoints'
 * fields, the root area (index root and table-specific area) and every row
 * of each global table and each object's table, key and value in hex; the
 * upcase tables (0x7, 0x8) as one hash each.
 *
 * Usage: rb-tdump IMAGE
 *        rb-tdump IMAGE --record PATH
 *        rb-tdump IMAGE --stream PATH
 *        rb-tdump IMAGE --rtree PATH
 *        rb-tdump IMAGE --layers PATH
 *        rb-tdump IMAGE --journal
 *
 * --record (spec 046): the record of the file or folder PATH (ASCII) as
 * "rec <hex>" and every page one level below its embedded root as
 * "page <lcn> <hex>", for comparing the 3.1/3.2 records the writer makes
 * with Windows' own (tests/review/s046-w3132-records.py).
 *
 * --stream (spec 046 W-3b; the 3.4 to 3.14 data row too, beta6): the
 * shape of the data stream table of the
 * file PATH, one line per node from the root down ("node DEPTH level L
 * flags F rows N base B"), for the 0x120 forms of F-WR-131 W-3b.
 *
 * --rtree (spec 046 W-3a, F-WR-132): the shape of the record tree of PATH,
 * one line per node from the embedded root down ("node DEPTH level L flags
 * F rows N"), each row of an inner node as "irow DEPTH I flags F k=KEY"
 * and the first and last key of a leaf as "leaf DEPTH k0=KEY kn=KEY".
 *
 * --journal (F-WR-132 W-13): the extent rows of the change journal's
 * stream, one line each ("run VCN COUNT VLCN FLAGS").
 *
 * --layers (spec 052, F-FEAT-073): the elements of the unnamed data of
 * the file PATH ("elem I ELEMENT PARENT") and every extent row of each
 * ("lrow I VCN COUNT VLCN FLAGS"), for comparing the rows the writer
 * leaves in a file with stream snapshots with Windows' own
 * (tests/lab/w24/snaprows.py).
 *
 * --digest PATH (spec 053 C-3, F-FEAT-074): every cluster of a
 * checksummed run (0xD0, 0x150) of the file PATH, read through the reader
 * (decompressed in a compressed container), is checked against the
 * row's digests; unwritten (0x40, 0xC0) runs are skipped, a plain written
 * run is an error. Prints "digest PATH checked N bad M plain P"; exit 1
 * when M or P is not 0.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_page.h"
#include "refs_stream.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wext.h"
#include "refs_wintg.h"

struct dump {
	const char *tag;
	u64 hash;
	bool fold;
	u64 rows;
};

static void hex(const u8 *p, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		printf("%02x", p[i]);
}

static int row_fn(void *ctx, const struct refs_row *row)
{
	struct dump *d = ctx;
	u32 i;

	d->rows++;
	if (d->fold) {
		for (i = 0; i < row->key_len; i++)
			d->hash = (d->hash ^ row->key[i]) * 0x100000001b3ULL;
		for (i = 0; i < row->val_len; i++)
			d->hash = (d->hash ^ row->val[i]) * 0x100000001b3ULL;
		return 0;
	}
	printf("%s row f%x k=", d->tag, row->flags);
	hex(row->key, row->key_len);
	printf(" v=");
	hex(row->val, row->val_len);
	printf("\n");
	return 0;
}

static void root_area(struct refs_volume *vol, const char *tag,
		      const struct refs_tree *t)
{
	struct refs_page *pg;
	u32 len;

	if (refs_tree_root(t, &pg)) {
		printf("%s root unreadable\n", tag);
		return;
	}
	len = refs_le32(pg->data + REFS_HDR_SIZE);	/* index header offset */
	if (len > pg->size - REFS_HDR_SIZE)
		len = 0;
	printf("%s rootarea ", tag);
	hex(pg->data + REFS_HDR_SIZE, len);
	printf(" ihdr ");
	hex(pg->data + pg->ihdr, REFS_IHDR_SIZE);
	printf("\n");
	refs_page_put(pg);
}

static void tree(struct refs_volume *vol, const char *tag,
		 const struct refs_tree *t, bool fold)
{
	struct dump d = { .tag = tag, .hash = 0xcbf29ce484222325ULL,
			  .fold = fold };
	struct refs_tree_info ti = {};

	root_area(vol, tag, t);
	if (refs_tree_iter(t, row_fn, &d, &ti))
		printf("%s unreadable\n", tag);
	printf("%s rows %llu rootcount %llu level %u", tag,
	       (unsigned long long)d.rows, (unsigned long long)ti.root_rows,
	       ti.root_level);
	if (fold)
		printf(" hash %016llx", (unsigned long long)d.hash);
	printf("\n");
}

/* The rows inside a record of a directory table (0x10 and 0x30 rows) */
struct recwalk {
	struct refs_volume *vol;
	u64 dir;
};

static int rec_fn(void *ctx, const struct refs_row *row)
{
	struct recwalk *w = ctx;
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .emb = row->val, .emb_len = row->val_len,
			       .table_id = w->dir };
	struct dump d = { .tag = "recrow", .hash = 0 };
	u16 type;

	if (row->key_len < 4)
		return 0;
	type = refs_le16(row->key);
	if (type != 0x10 && !(type == 0x30 && refs_le16(row->key + 2) == 1))
		return 0;
	printf("record k=");
	hex(row->key, row->key_len);
	printf("\n");
	if (refs_tree_iter(&t, row_fn, &d, NULL))
		printf("recrow unreadable\n");
	return 0;
}

static int obj_fn(void *ctx, const struct refs_object *o)
{
	struct refs_volume *vol = ctx;
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .root = &o->root, .table_id = o->id };
	char tag[32];

	snprintf(tag, sizeof(tag), "obj%llx", (unsigned long long)o->id);
	tree(vol, tag, &t, o->id == 7 || o->id == 8);
	if (o->id == 0x520 || o->id == 0x600) {
		struct recwalk w = { vol, o->id };

		t.cmp = NULL;
		refs_tree_iter(&t, rec_fn, &w, NULL);
	}
	return 0;
}

/*
 * --dirpages PATH (spec 056 FR-012 test): each page of directory PATH's
 * table as "page LEVEL LCN" with the page's first real LCN; with
 * REFS_TDUMP_OLDER set, the volume is read as of its older checkpoint;
 * PATH @N: global root N's table
 */
static int rec_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

static void dirpage_seen(void *ctx, const u64 *lcns, u32 nlcns,
			 const struct refs_page *pg)
{
	const u64 *id = ctx;

	if (nlcns && pg->table_id == *id)
		printf("page %u 0x%llx\n", pg->level,
		       (unsigned long long)lcns[0]);
}

static int dirpages(struct refs_volume *vol, const char *path)
{
	u32 n = strlen(path), i;
	u8 *u = calloc(2, n + 1), *nb = malloc(4096);
	struct refs_ns *ns = NULL;
	struct refs_object o;
	struct refs_entry e;
	struct refs_tree t = {};
	u64 id = REFS_NS_ROOT;
	int ret = 0;

	if (!u || !nb || n > 0x7FFF) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++)
		u[2 * i] = (u8)path[i];
	if (path[0] == '@') {		/* @N: global root N */
		const struct refs_global_root *g;

		i = strtoul(path + 1, NULL, 0);
		if (i >= vol->ck.nroots) {
			ret = -EINVAL;
			goto out;
		}
		g = &vol->ck.groots[i];
		id = g->table_id;
		printf("table 0x%llx\n", (unsigned long long)id);
		t.pc = &vol->pc;
		t.cmap = g->real ? NULL : &vol->cmap;
		t.root = &vol->ck.roots[i];
		t.table_id = id;
		goto walk;
	}
	if (strcmp(path, "/")) {
		ret = refs_ns_open(vol, &ns);
		if (!ret)
			ret = refs_ns_resolve(ns, u, (u16)n, &e, nb);
		if (!ret && !e.is_dir)
			ret = -ENOTDIR;
		if (ret)
			goto out;
		id = e.dir_id;
	}
	ret = refs_obj_lookup(vol, id, &o);
	if (ret)
		goto out;
	printf("dir 0x%llx\n", (unsigned long long)id);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &o.root;
	t.table_id = o.id;
walk:
	vol->pc.seen = dirpage_seen;
	vol->pc.seen_ctx = &id;
	ret = refs_tree_iter(&t, rec_none, NULL, NULL);
	vol->pc.seen = NULL;
out:
	if (ns)
		refs_ns_close(ns);
	free(u);
	free(nb);
	return ret;
}

/* --record PATH: the record and the pages right below its embedded root */
static int record(struct refs_volume *vol, const char *path)
{
	u32 n = strlen(path), i;
	u8 *u = calloc(2, n + 1), *nb = malloc(4096);
	struct refs_tree t = {};
	struct refs_recval rv = {};
	struct refs_entry e;
	struct refs_page *pg = NULL;
	struct refs_ns *ns = NULL;
	int ret;

	if (!u || !nb || n > 0x7FFF) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++)
		u[2 * i] = (u8)path[i];
	ret = refs_ns_open(vol, &ns);
	if (!ret)
		ret = refs_ns_resolve(ns, u, (u16)n, &e, nb);
	if (!ret)
		ret = refs_ns_record(ns, &e, &rv);
	if (ret)
		goto out;
	printf("rec holder 0x%llx ", (unsigned long long)rv.holder);
	hex(rv.val, rv.len);
	printf("\n");
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.table_id = rv.holder;
	t.emb = rv.val;
	t.emb_len = rv.len;
	ret = refs_tree_root(&t, &pg);
	for (i = 0; !ret && pg->level && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_page *lp;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		ret = refs_pageref_parse(row.val, row.val_len, REFS_REF_ROW_SIZE,
					 vol->vbr.clusters_per_page, &ref);
		if (!ret)
			ret = refs_page_read(&vol->pc, &vol->cmap, &ref, rv.holder,
					     refs_tree_page_flags(&t), &lp);
		if (ret)
			break;
		printf("page 0x%llx ", (unsigned long long)ref.lcn[0]);
		hex(lp->data, lp->size);
		printf("\n");
		refs_page_put(lp);
	}
	if (pg)
		refs_page_put(pg);
	refs_recval_free(&rv);
out:
	if (ns)
		refs_ns_close(ns);
	free(u);
	free(nb);
	return ret;
}

static int rtree_node(const struct refs_tree *t, struct refs_page *pg,
		      u32 depth, u32 cpp)
{
	struct refs_row row;
	u32 i;
	int ret = 0;

	printf("node %u level %u flags 0x%x rows %u\n", depth, pg->level,
	       pg->node_flags, pg->nrows);
	if (!pg->level && pg->nrows) {
		refs_page_row(pg, 0, &row);
		printf("leaf %u k0=", depth);
		hex(row.key, row.key_len);
		refs_page_row(pg, pg->nrows - 1, &row);
		printf(" kn=");
		hex(row.key, row.key_len);
		printf("\n");
	}
	for (i = 0; !ret && pg->level && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_page *cp;

		refs_page_row(pg, i, &row);
		printf("irow %u %u flags 0x%x k=", depth, i, row.flags);
		hex(row.key, row.key_len);
		printf("\n");
		ret = refs_pageref_parse(row.val, row.val_len,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (!ret)
			ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id,
					     refs_tree_page_flags(t), &cp);
		if (ret)
			break;
		ret = rtree_node(t, cp, depth + 1, cpp);
		refs_page_put(cp);
	}
	return ret;
}

/* --rtree PATH: the nodes of the record tree of PATH */
static int rtree(struct refs_volume *vol, const char *path)
{
	u32 n = strlen(path), i;
	u8 *u = calloc(2, n + 1), *nb = malloc(4096);
	struct refs_tree t = {};
	struct refs_recval rv = {};
	struct refs_entry e;
	struct refs_page *pg = NULL;
	struct refs_ns *ns = NULL;
	int ret;

	if (!u || !nb || n > 0x7FFF) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++)
		u[2 * i] = (u8)path[i];
	ret = refs_ns_open(vol, &ns);
	if (!ret)
		ret = refs_ns_resolve(ns, u, (u16)n, &e, nb);
	if (!ret)
		ret = refs_ns_record(ns, &e, &rv);
	if (ret)
		goto out;
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.table_id = rv.holder;
	t.emb = rv.val;
	t.emb_len = rv.len;
	ret = refs_tree_root(&t, &pg);
	if (!ret)
		ret = rtree_node(&t, pg, 0, vol->vbr.clusters_per_page);
	if (pg)
		refs_page_put(pg);
	refs_recval_free(&rv);
out:
	if (ns)
		refs_ns_close(ns);
	free(u);
	free(nb);
	return ret;
}

/* The data row of a record (key 0x160, 0, 0x80: F-REC-061) */
struct td_data {
	u8 *val;
	u32 len;
};

static int data_row_cb(void *ctx, const struct refs_row *row)
{
	static const u8 key[12] = { 0x60, 0x01, 0, 0, 0, 0, 0, 0, 0x80 };
	/* 3.4 to 3.14: prefix, then 2, 0x8000, the data attribute, 0x0E */
	static const u8 k34[8] = { 2, 0, 0x00, 0x80, 0x80, 0, 0x0E, 0 };
	struct td_data *d = ctx;

	if ((row->key_len < sizeof(key) ||
	     memcmp(row->key, key, sizeof(key))) &&
	    (row->key_len != 8 + 32 || memcmp(row->key + 8, k34, sizeof(k34)) ||
	     refs_le64(row->key + 16) != 0x1000))	/* the table row */
		return 0;
	d->val = malloc(row->val_len);
	if (!d->val)
		return -ENOMEM;
	memcpy(d->val, row->val, row->val_len);
	d->len = row->val_len;
	return REFS_ITER_STOP;
}

static int stream_node(const struct refs_tree *t, struct refs_page *pg,
		       u32 depth, u32 cpp)
{
	u32 i;
	int ret = 0;

	printf("node %u level %u flags 0x%x rows %u base 0x%llx\n", depth,
	       pg->level, pg->node_flags, pg->nrows,
	       (unsigned long long)refs_le64(pg->data + pg->ihdr +
					     REFS_IHDR_BASE_KEY_OFF));
	for (i = 0; !ret && pg->level && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_page *cp;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		ret = refs_pageref_parse(row.val, row.val_len,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (!ret)
			ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id,
					     REFS_PAGE_COMPACT, &cp);
		if (ret)
			break;
		ret = stream_node(t, cp, depth + 1, cpp);
		refs_page_put(cp);
	}
	return ret;
}

/* --stream PATH: the nodes of the file's data stream table */
static int stream(struct refs_volume *vol, const char *path)
{
	u32 n = strlen(path), i;
	u8 *u = calloc(2, n + 1), *nb = malloc(4096);
	struct refs_tree t = {}, st = {};
	struct refs_recval rv = {};
	struct td_data d = {};
	struct refs_entry e;
	struct refs_page *pg = NULL;
	struct refs_ns *ns = NULL;
	int ret;

	if (!u || !nb || n > 0x7FFF) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++)
		u[2 * i] = (u8)path[i];
	ret = refs_ns_open(vol, &ns);
	if (!ret)
		ret = refs_ns_resolve(ns, u, (u16)n, &e, nb);
	if (!ret)
		ret = refs_ns_record(ns, &e, &rv);
	if (ret)
		goto out;
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.table_id = rv.holder;
	t.emb = rv.val;
	t.emb_len = rv.len;
	ret = refs_tree_iter(&t, data_row_cb, &d, NULL);
	if (ret > 0)
		ret = 0;
	if (!ret && !d.val)
		ret = -ENOENT;
	if (!ret) {
		st.pc = &vol->pc;
		st.cmap = &vol->cmap;
		st.table_id = rv.holder;
		st.emb = d.val;
		st.emb_len = d.len;
		st.cmp = refs_cmp_extent_key;
		st.compact = true;
		ret = refs_tree_root(&st, &pg);
	}
	if (!ret)
		ret = stream_node(&st, pg, 0, vol->vbr.clusters_per_page);
	if (pg)
		refs_page_put(pg);
	free(d.val);
	refs_recval_free(&rv);
out:
	if (ns)
		refs_ns_close(ns);
	free(u);
	free(nb);
	return ret;
}

static int jrow(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
		u16 flags)
{
	printf("run %llu %u 0x%llx 0x%x\n", (unsigned long long)vcn, count,
	       (unsigned long long)vlcn, flags);
	return 0;
}

static int lrow_fn(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
		   u16 flags)
{
	printf("lrow %u %llu %u 0x%llx 0x%x\n", layer, (unsigned long long)vcn,
	       count, (unsigned long long)vlcn, flags);
	return 0;
}

/* --layers: the elements of PATH's unnamed data and their rows */
static int layers(struct refs_volume *vol, const char *path)
{
	u32 n = strlen(path), i;
	u8 *u = calloc(2, n + 1), *nb = malloc(4096);
	struct refs_stream_info info;
	struct refs_stream *s = NULL;
	struct refs_ns *ns = NULL;
	struct refs_entry e;
	int ret;

	if (!u || !nb || n > 0x7FFF) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++)
		u[2 * i] = (u8)path[i];
	ret = refs_ns_open(vol, &ns);
	if (!ret)
		ret = refs_ns_resolve(ns, u, (u16)n, &e, nb);
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_DATA, NULL, 0, &s);
	if (ret)
		goto out;
	refs_stream_stat(s, &info);
	printf("size %llu\n", (unsigned long long)info.size);
	for (i = 0; !ret && i < refs_stream_layers(s); i++) {
		u64 elem, parent;

		ret = refs_stream_layer(s, i, &elem, &parent, NULL, NULL);
		if (!ret)
			printf("elem %u 0x%llx 0x%llx\n", i,
			       (unsigned long long)elem,
			       (unsigned long long)parent);
	}
	if (!ret)
		ret = refs_stream_extents(s, lrow_fn, NULL);
out:
	refs_stream_close(s);
	if (ns)
		refs_ns_close(ns);
	free(u);
	free(nb);
	return ret;
}

/* --journal: the rows of the change journal's stream (object 0x520) */
static int journal(struct refs_volume *vol)
{
	static const char cj[] = "Change Journal";
	u8 u[2 * (sizeof(cj) - 1)], *nb = malloc(4096);
	struct refs_stream *s = NULL;
	struct refs_ns *ns = NULL;
	struct refs_entry e;
	u32 i;
	int ret;

	if (!nb)
		return -ENOMEM;
	for (i = 0; i < sizeof(cj) - 1; i++) {
		u[2 * i] = (u8)cj[i];
		u[2 * i + 1] = 0;
	}
	ret = refs_ns_open(vol, &ns);
	if (!ret)
		ret = refs_ns_lookup(ns, 0x520, u, sizeof(cj) - 1, &e, nb);
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_JOURNAL, NULL, 0, &s);
	if (!ret)
		ret = refs_stream_extents(s, jrow, NULL);
	refs_stream_close(s);
	if (ns)
		refs_ns_close(ns);
	free(nb);
	return ret;
}

static int digest_row(void *ctx, const struct refs_row *row)
{
	return refs_wext_load_row(ctx, row->val, row->val_len);
}

/* --digest PATH: the clusters of the checksummed runs against their digests */
static int digest_check(struct refs_volume *vol, const char *path)
{
	u32 n = strlen(path), i, done, cs = vol->vbr.cluster_size;
	u8 *u = calloc(2, n + 1), *nb = malloc(4096), *cl = malloc(cs);
	u64 checked = 0, bad = 0, plain = 0, k;
	struct refs_wext_map m = {};
	struct refs_tree_info ti;
	struct refs_stream *s = NULL;
	struct refs_ns *ns = NULL;
	struct refs_entry e;
	int ret;

	if (!u || !nb || !cl || n > 0x7FFF) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++)
		u[2 * i] = (u8)path[i];
	ret = refs_wext_geom_ck(&vol->vbr, vol->ck.flags, &m.g);
	if (!ret)
		ret = refs_ns_open(vol, &ns);
	if (!ret)
		ret = refs_ns_resolve(ns, u, (u16)n, &e, nb);
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_DATA, NULL, 0, &s);
	if (!ret)
		ret = refs_stream_rows_info(s, digest_row, &m, &ti);
	for (i = 0; !ret && i < m.n; i++) {
		const struct refs_wext *r = &m.r[i];

		if (r->flags == REFS_WEXT_WRITTEN) {
			plain += r->n;
			continue;
		}
		if (r->flags != m.g.csum_flag || !r->dig)
			continue;
		for (k = 0; !ret && k < r->n; k++) {
			memset(cl, 0, cs);
			ret = refs_stream_read(s, (r->vcn + k) * cs, cl, cs,
					       &done);
			if (ret)
				break;
			checked++;
			if (refs_wintg_verify(&m.g, cl, 1, r->dig + k *
					      m.g.units_per_cluster *
					      m.g.dsize))
				bad++;
		}
	}
	if (!ret)
		printf("digest %s checked %llu bad %llu plain %llu\n", path,
		       (unsigned long long)checked, (unsigned long long)bad,
		       (unsigned long long)plain);
	if (!ret && (bad || plain))
		ret = -EIO;
out:
	refs_wext_free(&m);
	refs_stream_close(s);
	if (ns)
		refs_ns_close(ns);
	free(u);
	free(nb);
	free(cl);
	return ret;
}

int main(int argc, char **argv)
{
	struct refs_volume *vol;
	struct refs_dev *dev;
	const struct refs_ckpt *ck;
	struct refs_open_opts oo = {};
	u32 i;

	if (argc != 2 && (argc != 4 || (strcmp(argv[2], "--record") &&
					strcmp(argv[2], "--stream") &&
					strcmp(argv[2], "--rtree") &&
					strcmp(argv[2], "--layers") &&
					strcmp(argv[2], "--digest") &&
					strcmp(argv[2], "--dirpages"))) &&
	    (argc != 3 || strcmp(argv[2], "--journal"))) {
		fprintf(stderr,
			"usage: rb-tdump IMAGE [--record PATH | --stream PATH | --rtree PATH | --layers PATH | --digest PATH | --dirpages PATH | --journal]\n");
		return 2;
	}
	oo.older_ckpt = !!getenv("REFS_TDUMP_OLDER");
	if (refs_filedev_open(argv[1], &dev) ||
	    refs_volume_open(dev, &oo, &vol)) {
		fprintf(stderr, "rb-tdump: %s: cannot open\n", argv[1]);
		return 2;
	}
	if (argc == 3) {
		int ret = journal(vol);

		if (ret)
			fprintf(stderr, "rb-tdump: journal: %d\n", ret);
		refs_volume_close(vol);
		refs_dev_put(dev);
		return ret ? 1 : 0;
	}
	if (argc == 4) {
		int ret;

		if (!strcmp(argv[2], "--stream"))
			ret = stream(vol, argv[3]);
		else if (!strcmp(argv[2], "--rtree"))
			ret = rtree(vol, argv[3]);
		else if (!strcmp(argv[2], "--layers"))
			ret = layers(vol, argv[3]);
		else if (!strcmp(argv[2], "--digest"))
			ret = digest_check(vol, argv[3]);
		else if (!strcmp(argv[2], "--dirpages"))
			ret = dirpages(vol, argv[3]);
		else
			ret = record(vol, argv[3]);

		if (ret)
			fprintf(stderr, "rb-tdump: %s: %d\n", argv[3], ret);
		refs_volume_close(vol);
		refs_dev_put(dev);
		return ret ? 1 : 0;
	}
	ck = &vol->ck;
	printf("vbr version 3.%u flags 0x%x clusters 0x%llx cont 0x%llx default %d\n",
	       vol->vbr.minor, vol->vbr.flags,
	       (unsigned long long)vol->vbr.clusters,
	       (unsigned long long)vol->vbr.container_size,
	       vol->vbr.cont_size_default);
	printf("ckpt lcn0 0x%llx lcn1 0x%llx copy %d clock 0x%llx other 0x%llx",
	       (unsigned long long)vol->sb.ckpt_lcn[0],
	       (unsigned long long)vol->sb.ckpt_lcn[1], ck->copy,
	       (unsigned long long)ck->clock,
	       (unsigned long long)ck->other_clock);
	printf(" flags 0x%x ver %u.%u fmt %u.%u refsize 0x%x log 0x%llx payload 0x%x+0x%x\n",
	       ck->flags, ck->major,
	       ck->minor, ck->fmt_major, ck->fmt_minor, ck->ref_size,
	       (unsigned long long)ck->log_lsn, ck->pl_off, ck->pl_len);
	for (i = 0; i < ck->nroots; i++) {
		const struct refs_global_root *g = &ck->groots[i];
		struct refs_tree t = { .pc = &vol->pc,
				       .cmap = g->real ? NULL : &vol->cmap,
				       .root = &ck->roots[i],
				       .table_id = g->table_id };
		char tag[32];

		if (i == REFS_ROOT_OBJECT || i == REFS_ROOT_OBJECT2)
			t.cmp = refs_cmp_obj_key;
		snprintf(tag, sizeof(tag), "root%u", i);
		tree(vol, tag, &t, false);
	}
	refs_obj_iter(vol, obj_fn, vol);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return 0;
}
