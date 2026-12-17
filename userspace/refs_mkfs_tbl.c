// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_tbl.c - the page store and the table helpers of mkfs.refs (spec
 * 040 part G). A page handed over by the tree builder is built, sealed and
 * written at once; its reference (with the final CRC-64) goes back to the
 * parent row, so no digest has to be patched in later. The pages of the
 * three allocator tables are reserved before their rows are final
 * (refs_alloc_table_pages()), then built into those places.
 *
 * Choices, not format facts:
 *  - the pages of one table are written leaves first (the bulk build's
 *    order); the places are first fit from the allocator (F-WR-079: the page
 *    places of 3.7 and 3.14 are a free choice, and so are 3.4's, Q-094 (6));
 *  - the keys of the small system tables are ordered as u32 words from the
 *    first on (the 0x530 keys start with the row length, F-WR-069); the
 *    tables are built in the order the content gives, the comparator only
 *    checks it.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "refs_le.h"
#include "refs_mkfs_fmt.h"
#include "refs_util.h"
#include "refs_wnode.h"
#include "refs_wtx.h"
#include "refs_wpage.h"

/* Rows of a container table value: 0xA0 at 4 KiB, 0xE0 at 64 KiB (F-CONT-010) */
#define CONT_VAL_4K	0xA0
#define CONT_VAL_64K	0xE0
#define CONT_FLAGS_OFF	0x10
#define CONT_LEN_OFF	0x18
#define CONT_RANGES_OFF	0x4C

/**
 * refs_mkfs_cmp_words() - key order of the small system tables
 * @ctx: unused
 * @a: first key
 * @alen: its length
 * @b: second key
 * @blen: its length
 * @res: receives negative, zero or positive
 *
 * Compares u32 words from the first on, a missing word is zero.
 *
 * Return: 0.
 */
int refs_mkfs_cmp_words(const void *ctx, const u8 *a, u16 alen, const u8 *b,
			u16 blen, int *res)
{
	u16 n = (alen > blen ? alen : blen) / 4 + 1, i;

	for (i = 0; i < n; i++) {
		u32 x = 0, y = 0;
		u16 j;

		for (j = 0; j < 4; j++) {
			if (4 * i + j < alen)
				x |= (u32)a[4 * i + j] << (8 * j);
			if (4 * i + j < blen)
				y |= (u32)b[4 * i + j] << (8 * j);
		}
		if (x != y) {
			*res = x < y ? -1 : 1;
			return 0;
		}
	}
	*res = 0;
	return 0;
}

/* A sealed page waits in memory for the first write */
static int keep(struct refs_mkfs_fmt *f, u64 lcn, const u8 *data, u32 size)
{
	if (f->npend == f->cap) {
		u32 cap = f->cap ? 2 * f->cap : 256;
		struct refs_mkfs_pend *p = realloc(f->pend, cap * sizeof(*p));

		if (!p)
			return -ENOMEM;
		f->pend = p;
		f->cap = cap;
	}
	f->pend[f->npend].data = malloc(size);
	if (!f->pend[f->npend].data)
		return -ENOMEM;
	memcpy(f->pend[f->npend].data, data, size);
	f->pend[f->npend].lcn = lcn;
	f->npend++;
	return 0;
}

static int fmt_put(void *ctx, const struct refs_wnode *n,
		   const struct refs_pageref *old, struct refs_pageref *out)
{
	struct refs_mkfs_fmt *f = ctx;
	const struct refs_vbr *v = &f->v;
	enum refs_walloc_kind k = refs_wtx_kind(n->table_id);
	struct refs_walloc_place pl;
	u64 lcns[REFS_REF_LCNS] = {};
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u32 i;
	int ret;

	if (f->count_only) {
		memset(out, 0, sizeof(*out));
		f->counted++;
		for (i = 0; i < v->clusters_per_page; i++)
			out->lcn[i] = 0x1000 * f->counted + i;
		out->csum_type = refs_wr_page_csum_type();
		out->digest_len = 8;
		out->digest = f->counted;
		return 0;
	}
	if (f->cur) {
		if (f->cur->next >= f->cur->n)
			return -ENOSPC;
		pl = f->cur->pl[f->cur->next++];
	} else if (f->oa) {
		ret = refs_mkfs_oalloc_take(f->oa, k, &pl);
		if (ret)
			return ret;
	} else {
		ret = refs_alloc_take(&f->al, k, v->clusters_per_page, &pl);
		if (ret)
			return ret;
	}
	for (i = 0; i < v->clusters_per_page; i++)
		lcns[i] = pl.vlcn + i;
	refs_wnode_args(n, &a);
	a.volsig = f->volsig;
	a.clock = f->page_clock;
	a.delta_keys = f->delta_keys;
	a.lcns = lcns;
	ret = refs_wpage_init(&pg, &a);
	if (!ret)
		ret = refs_wnode_emit(n, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret && f->defer)
		ret = keep(f, pl.lcn, pg.data, pg.size);
	else if (!ret)
		ret = refs_dev_write_clusters(f->dev, v, pl.lcn, pg.data,
					      v->clusters_per_page);
	if (!ret) {
		*out = pg.ref;
		f->pages++;
	}
	refs_wpage_free(&pg);
	return ret;
}

static int fmt_free(void *ctx, const struct refs_pageref *old)
{
	return -EINVAL;
}

/** @refs_mkfs_fmt_ops: the format's page back end for refs_wtree_bulk() */
const struct refs_wtree_ops refs_mkfs_fmt_ops = {
	.put = fmt_put,
	.free = fmt_free,
};

/**
 * refs_mkfs_fmt_flush() - write the pages kept in memory
 * @f: the format
 *
 * Return: 0 or the first write error (the rest is still released by
 * refs_mkfs_fmt_free()).
 */
int refs_mkfs_fmt_flush(struct refs_mkfs_fmt *f)
{
	u32 i;
	int ret = 0;

	for (i = 0; i < f->npend && !ret; i++)
		ret = refs_dev_write_clusters(f->dev, &f->v, f->pend[i].lcn,
					      f->pend[i].data,
					      f->v.clusters_per_page);
	return ret;
}

/**
 * refs_mkfs_fmt_free() - release the pages kept in memory
 * @f: the format
 */
void refs_mkfs_fmt_free(struct refs_mkfs_fmt *f)
{
	u32 i;

	for (i = 0; i < f->npend; i++)
		free(f->pend[i].data);
	free(f->pend);
	f->pend = NULL;
	f->npend = 0;
	f->cap = 0;
}

/**
 * refs_mkfs_fmt_table() - build one table from sorted rows
 * @f: the format
 * @table_id: the table (F-BTREE-008)
 * @schema: its schema ID
 * @cmp: key order
 * @cmp_ctx: its context
 * @rows: the rows in strictly rising order
 * @n: their number (0 for an empty table)
 * @tsa: the table-specific area of the root, NULL for zeros
 * @tsa_len: its length, 0 for the schema's
 * @root16: index root +0x16 of the root page (F-BTREE-065): 0 except on the
 *	roots F-WR-037 names
 * @root: receives the root reference
 *
 * Return: 0 or the error of the bulk build.
 */
int refs_mkfs_fmt_table(struct refs_mkfs_fmt *f, u64 table_id, u32 schema,
			refs_key_cmp cmp, const void *cmp_ctx,
			const struct refs_row *rows, u32 n, const u8 *tsa,
			u32 tsa_len, u16 root16, struct refs_pageref *root)
{
	struct refs_wbulk wb;

	memset(&wb, 0, sizeof(wb));
	wb.v = &f->v;
	wb.ops = &refs_mkfs_fmt_ops;
	wb.ops_ctx = f;
	wb.table_id = table_id;
	wb.schema = schema;
	wb.cmp = cmp;
	wb.cmp_ctx = cmp_ctx;
	wb.upcase = f->upcase;
	wb.tsa = tsa;
	wb.tsa_len = tsa_len;
	wb.root16 = root16;
	return refs_wtree_bulk(&wb, rows, n, root, NULL, NULL);
}

/**
 * refs_mkfs_fmt_reserve() - take places for the pages of a table to come
 * @f: the format
 * @q: the queue, grown by @pages places
 * @k: the kind of the pages
 * @pages: how many pages
 *
 * Return: 0, -ENOMEM or the allocator's error (the queue keeps what was
 * taken).
 */
int refs_mkfs_fmt_reserve(struct refs_mkfs_fmt *f, struct refs_mkfs_q *q,
			  enum refs_walloc_kind k, u32 pages)
{
	struct refs_walloc_place *p;
	u32 i;
	int ret;

	p = realloc(q->pl, (size_t)(q->n + pages + 1) * sizeof(*p));
	if (!p)
		return -ENOMEM;
	q->pl = p;
	for (i = 0; i < pages; i++) {
		ret = f->oa ? refs_mkfs_oalloc_take(f->oa, k, &q->pl[q->n]) :
		      refs_alloc_take(&f->al, k, f->v.clusters_per_page,
				      &q->pl[q->n]);
		if (ret)
			return ret;
		q->n++;
	}
	return 0;
}

/**
 * refs_mkfs_fmt_leaf() - one leaf page of rows at a given place
 * @f: the format
 * @pl: the place (taken by the caller)
 * @table_id: the page's table ID (a directory: the record's holder,
 *	F-REC-008)
 * @schema: the schema of the tree it belongs to
 * @rows: the rows, in key order
 * @n: their number
 * @ref: receives the page's reference
 *
 * The leaf below a 3.1/3.2 record (F-WR-127): a non-root leaf page in the
 * page header form of every other page (F-BTREE-001 to F-BTREE-008).
 *
 * Return: 0, the page builder's error, -ENOMEM, an I/O error.
 */
int refs_mkfs_fmt_leaf(struct refs_mkfs_fmt *f,
		       const struct refs_walloc_place *pl, u64 table_id,
		       u32 schema, const struct refs_row *rows, u32 n,
		       struct refs_pageref *ref)
{
	const struct refs_vbr *v = &f->v;
	u64 lcns[REFS_REF_LCNS] = {};
	struct refs_wpage_args a = {};
	struct refs_wpage pg;
	u32 i;
	int ret;

	for (i = 0; i < v->clusters_per_page; i++)
		lcns[i] = pl->vlcn + i;
	a.v = v;
	a.volsig = f->volsig;
	a.table_id = table_id;
	a.schema = schema;
	a.clock = f->page_clock;
	a.lcns = lcns;
	ret = refs_wpage_init(&pg, &a);
	for (i = 0; !ret && i < n; i++)
		ret = refs_wpage_add_row(&pg, &rows[i]);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret && f->defer)
		ret = keep(f, pl->lcn, pg.data, pg.size);
	else if (!ret)
		ret = refs_dev_write_clusters(f->dev, v, pl->lcn, pg.data,
					      v->clusters_per_page);
	if (!ret) {
		*ref = pg.ref;
		f->pages++;
	}
	refs_wpage_free(&pg);
	return ret;
}

/**
 * refs_mkfs_fmt_q_free() - release a queue
 * @q: the queue
 */
void refs_mkfs_fmt_q_free(struct refs_mkfs_q *q)
{
	free(q->pl);
	memset(q, 0, sizeof(*q));
}

/**
 * refs_mkfs_fmt_cont_rows() - the rows of the container table (F-CONT-002
 *	to F-CONT-010)
 * @f: the format, after every page was taken
 * @rows: receives the allocated row array, one row per container
 * @blob: receives the allocated values
 *
 * Key and the start of the value: the container ID and 0x100000000; +0x14
 * and the counters from the allocator (refs_alloc_cont_fill()); +0x18 the
 * clusters of the container; +0x4C one range; the range at the end of the
 * value: the container's real start and its length. Flag bits of +0x10 are
 * zero (F-CONT-005 names only +0x14 and bits 0x2 and 0x8, both clear).
 *
 * Return: 0, -ENOMEM or the allocator's error.
 */
int refs_mkfs_fmt_cont_rows(struct refs_mkfs_fmt *f, struct refs_row **rows,
			    u8 **blob)
{
	u32 vl = f->v.cluster_size == 4096 ? CONT_VAL_4K : CONT_VAL_64K, i;
	u32 n = f->al.ncont;
	struct refs_row *r = calloc(n ? n : 1, sizeof(*r));
	u8 *b = calloc(n ? n : 1, vl);
	int ret = 0;

	if (!r || !b) {
		free(r);
		free(b);
		return -ENOMEM;
	}
	for (i = 0; i < n && !ret; i++) {
		const struct refs_acont *c = &f->al.cont[i];
		u8 *v = b + (size_t)i * vl;

		refs_put_le64(v, c->id);
		refs_put_le64(v + 8, 0x100000000ULL);
		ret = refs_alloc_cont_fill(&f->al, i, v, vl);
		refs_put_le64(v + CONT_LEN_OFF, c->len);
		refs_put_le32(v + CONT_RANGES_OFF, 1);
		refs_put_le64(v + vl - 16, c->start);
		refs_put_le64(v + vl - 8, c->len);
		r[i].key = v;
		r[i].key_len = 16;
		r[i].val = v;
		r[i].val_len = vl;
	}
	if (ret) {
		free(r);
		free(b);
		return ret;
	}
	*rows = r;
	*blob = b;
	return 0;
}
