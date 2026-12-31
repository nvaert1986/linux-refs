// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_rapply.c - the apply pass of a log replay (spec 041 part C, FR-016,
 * FR-023, FR-025 to FR-030): one 030 write transaction on the replay's
 * overlay device; the applied transactions' records in window order
 * through the 032 tree writer, so splits, merges, page allocation and
 * copy-on-write are side effects as in Windows' replay (F-LOG-019).
 *
 * Tables are opened by path level by level (F-LOG-005, F-LOG-019): level 0
 * is the object's own tree (its object-table row), every further level the
 * row with the element's key in the table opened so far, whose value is an
 * embedded table (F-REC-002). In a record table an element names its row
 * by the key without its 8-byte prefix (F-LOG-005, F-LOG-019); a record
 * without a path works on the table of the record before it (F-LOG-005).
 *
 * The handlers, each checked against Windows' replayed images (F-LOG-019,
 * four passes, which checked the per-code rules of the driver):
 *  - 0x00 opens a table, creating the last level when it is missing: a new
 *    object (one element) or an empty embedded table, as the ordinary
 *    write path makes them (G-02);
 *  - 0x01, 0x02, 0x03 insert, delete and update a row; 0x03 matches a
 *    directory name key whatever its u16 at +2 and keeps the stored key;
 *  - 0x04, 0x1F, 0x20, 0x0D write into the table root: 0x04 at its value
 *    1 from the root area (+0x28), 0x1F the stream summary and its flags
 *    (area +0x00, D), 0x20 the user payload (root +0x50), 0x0D the
 *    integrity algorithm (root +0x16) and enforcement bit (0x2 of root
 *    +0x08), D unless it changes nothing (F-LOG-012, Q-115 G-23);
 *  - 0x05 moves a row to a new parent with a new key;
 *  - 0x06 to 0x09, 0x0B edit the extent rows of a stream table without
 *    merging runs (F-LOG-019 second pass); 0x06's row flags are 0x40 OR
 *    its value 1, a 0x20 run maps no data and replaces only runs without
 *    data (fourth pass); a run with data marks its clusters in the data
 *    allocator (table 0x21) unless its allocator clock is older than the
 *    checkpoint's, 0x07 frees the clusters it unmaps;
 *  - 0x0A maps the source stream's runs into the target range, frees the
 *    clusters the range mapped and, with an allocator clock not older than
 *    the checkpoint's, counts each source cluster once more in root 6
 *    (F-LOG-012, fourth pass);
 *  - 0x0E adds the parent-child row (root 4), 0x0F deletes a table (with
 *    value 0 the (parent, object) row of root 4 too, G-24), 0x10 sets the
 *    payload of the object-table row, 0x12 changes nothing.
 * Records with pages below (multi-level records) are read and edited
 * through the transaction; a table with pages below inside one refuses.
 * After the window every changed object's row gets +0x18 = the window's end
 * (F-LOG-019, G-13). Every limit refuses with a reason; none guesses.
 */
#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_attr.h"
#include "refs_cont.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_util.h"
#include "refs_wbulk.h"
#include "refs_wdata.h"
#include "refs_wdirrow.h"
#include "refs_wext.h"
#include "refs_wns.h"
#include "refs_wobj.h"
#include "refs_wrec.h"
#include "refs_wsd.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wusn.h"
#include "refs_wver.h"

#define RA_OBJ_VAL_MAX	256
/* Object 0x530's table: the security descriptors (F-OBJ-020) */
#define RA_SCHEMA_SD	0x140
#define RA_MAX_PATH	REFS_MAX_DEPTH
#define RA_EMB_MAX	4096
/* The 8-byte prefix of a record table's row keys (F-LOG-005) */
#define RA_PREFIX	8
/* Root area (F-BTREE-025) and the user payload of a stream table */
#define RA_AREA		0x28
#define RA_USER		0x50
/* The stream summary of 0x1F: root +0x20 plus the driver's offsets (F-LOG-019) */
#define RA_SUM_ALLOC	0x30
#define RA_SUM_SIZE	0x38
#define RA_SUM_VDL	0x40
/* 0x0D: algorithm at root +0x16, enforcement bit 0x2 of root +0x08 (F-LOG-012) */
#define RA_INTG_FLAGS	0x08
#define RA_INTG_OFF	0x0002
#define RA_INTG_TYPE	0x16
#define RA_INTG_KEEP	0xFFFF
#define RA_INTG_BAD	0xFF
/* 0x1F: the stream flags, u16 at the root area's +0x00 (F-LOG-012) */
#define RA_AREA_OFF	0x04
/* Root 6, the block reference counts (F-WR-046, F-WR-081) */
#define RA_RC_ROOT	6
#define RA_RC_RANGE	0x400
#define RA_RC_KEY	16
#define RA_RC_HDR	0x10
#define RA_RC_ONE	0x14
#define RA_RC_SUM	0x18
#define RA_RC_ENTRY	0x1C
#define RA_RC_VAL	2080
#define RA_RC_COUNT	0x1FFF
/* Extent rows (F-REC-063 to F-REC-067, F-REC-076) */
#define RA_X_LCN	0x00
#define RA_X_FLAGS	0x08
#define RA_X_LEN	0x0A
#define RA_X_VCN	0x0C
#define RA_X_COUNT	0x14
#define RA_X_COMPACT	0x40
#define RA_X_WRITTEN	0x10
#define RA_X_NODATA	0x20
#define RA_X_DIGEST	0x180
/* The table-set row of a 3.7 and 3.14 create (F-LOG-019, F-REC-056) */
#define RA_TSET_LEN	40
/* 0x01 value 3: the bits a stored row gets (F-LOG-019 fifth pass, G-28) */
#define RA_ROW_FLAGS	0x3
/* Record attribute integrity (F-WR-075, refs_wrec.h) */
#define RA_SI_ATTR	(RA_AREA + REFS_WREC_SI_ATTR)

/* One element of a table path, its key a copy */
struct ra_elt {
	u32 holder;
	u32 schema;
	u8 *key;
	u16 klen;
};

struct ra_path {
	struct ra_elt e[RA_MAX_PATH];
	u32 n;
};

/* A row found: copies of its key, value and flags */
struct ra_row {
	u8 *key;
	u16 klen;
	u8 *val;
	u32 vlen;
	u16 flags;
	bool found;
	int err;
};

/* An open edit of an object's own tree (level 0) */
struct ra_obj {
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	u64 id;
};

/* A path resolved: the object and the rows of levels 1 to n - 1 */
struct ra_tgt {
	const struct ra_path *pa;
	struct ra_obj o;
	struct ra_row lv[RA_MAX_PATH];
	u32 d;
	bool open;
};

/* One run of a stream table, as the extent rows hold it */
struct ra_run {
	u64 vcn;
	u64 vlcn;
	u32 n;
	u16 flags;
	u8 *dig;
};

struct ra_runs {
	struct ra_run *r;
	u32 n;
	u32 cap;
};

struct ra_ctx {
	struct refs_wtx *tx;
	const struct refs_wpolicy *pol;
	const u16 *upcase;
	struct refs_rplan *p;
	struct refs_alloc *al;
	struct refs_wext_geom g;
	int geom;
	u32 idx;
	u32 ti;
	const struct refs_rtx *t;
	const struct refs_mlog_rec *r;
	struct ra_path cur;	/* the previous record's path (F-LOG-005) */
	bool have_cur;
	u64 *chg;		/* objects changed, for +0x18 (G-13) */
	u32 nchg;
	u32 chgcap;
	u64 max_new;		/* the highest object ID created */
	bool ml_rec;		/* a multi-level record may be edited */
	enum refs_rwhy why;
	u64 detail;
};

static void path_free(struct ra_path *pa)
{
	u32 i;

	for (i = 0; i < pa->n; i++)
		refs_free(pa->e[i].key);
	pa->n = 0;
}

static bool rec_schema(u32 schema)
{
	switch (schema) {
	case REFS_SCHEMA_FILE_31:	/* 3.1, 3.2: F-LOG-019 seventh pass */
	case REFS_SCHEMA_FILE_34:
	case REFS_SCHEMA_FILE_37:
	case REFS_SCHEMA_FILE_314:
	case REFS_SCHEMA_DIRREC_31:
	case REFS_SCHEMA_DIRREC_34:
	case REFS_SCHEMA_DIRREC_37:
	case REFS_SCHEMA_DIRREC_314:
		return true;
	}
	return false;
}

static bool stream_schema(u32 schema)
{
	return schema == REFS_SCHEMA_STREAM_120 ||
	       schema == REFS_SCHEMA_STREAM_1A0 ||
	       schema == REFS_SCHEMA_STREAM_200;
}

/*
 * The key order of a table by its schema; false for a table this pass
 * does not edit
 */
static bool tbl_order(u32 schema, const u16 *upcase, refs_key_cmp *cmp,
		      const void **ctx, bool *compact)
{
	*ctx = NULL;
	*compact = false;
	if (schema == REFS_SCHEMA_DIRECTORY) {
		*cmp = refs_ns_key_cmp;
		*ctx = upcase;
		return true;
	}
	if (rec_schema(schema)) {
		*cmp = refs_wns_rec_key_cmp;
		return true;
	}
	/*
	 * the security descriptor table: its rows in F-BTREE-071's order;
	 * its 0x01 and 0x02 records follow F-LOG-012 as any row's (the 3.1
	 * to 3.3 windows insert new descriptors there, F-LOG-019 seventh
	 * pass)
	 */
	if (schema == RA_SCHEMA_SD) {
		*cmp = refs_wsd_key_cmp;
		return true;
	}
	if (stream_schema(schema)) {
		*cmp = refs_cmp_extent_key;
		*compact = true;
		return true;
	}
	return false;
}

static int fail(struct ra_ctx *c, enum refs_rwhy why, u64 detail)
{
	if (c->why == REFS_RWHY_OK) {
		c->why = why;
		c->detail = detail;
	}
	return -EROFS;
}

static int elt_set(struct ra_elt *e, u32 holder, u32 schema, const u8 *key,
		   u32 klen)
{
	if (!klen || klen > U16_MAX)
		return -EINVAL;
	e->key = refs_alloc(klen);
	if (!e->key)
		return -ENOMEM;
	memcpy(e->key, key, klen);
	e->klen = klen;
	e->holder = holder;
	e->schema = schema;
	return 0;
}

static int path_copy(const struct refs_mlog_rec *r, struct ra_path *pa)
{
	u32 i;
	int ret;

	pa->n = 0;
	if (r->npath > RA_MAX_PATH)
		return -E2BIG;
	for (i = 0; i < r->npath; i++) {
		const u8 *key;
		u32 klen, holder, schema;

		ret = refs_mlog_path(r, i, &holder, &schema, &key, &klen) ?
		      -EINVAL : elt_set(&pa->e[i], holder, schema, key, klen);
		if (ret) {
			path_free(pa);
			return ret;
		}
		pa->n = i + 1;
	}
	return 0;
}

/* 0x05's new parent path, its value 0 (F-LOG-019 G-10) */
static int path_embedded(const u8 *v, u32 len, struct ra_path *pa)
{
	u32 i, n, holder, schema, klen;
	const u8 *key;
	int ret;

	pa->n = 0;
	ret = refs_rplan_embedded_path(v, len, 0, &holder, &schema, &key,
				       &klen);
	if (ret < 0)
		return ret;
	n = ret;
	if (n > RA_MAX_PATH)
		return -E2BIG;
	for (i = 0; i < n; i++) {
		ret = refs_rplan_embedded_path(v, len, i, &holder, &schema,
					       &key, &klen);
		if (ret >= 0)
			ret = elt_set(&pa->e[i], holder, schema, key, klen);
		if (ret < 0) {
			path_free(pa);
			return ret;
		}
		pa->n = i + 1;
	}
	return 0;
}

static void row_free(struct ra_row *r)
{
	refs_free(r->key);
	refs_free(r->val);
	memset(r, 0, sizeof(*r));
}

static int row_copy(struct ra_row *out, const u8 *key, u16 klen,
		    const u8 *val, u32 vlen, u16 flags)
{
	out->key = refs_alloc(klen ? klen : 1);
	out->val = refs_alloc(vlen ? vlen : 1);
	if (!out->key || !out->val) {
		row_free(out);
		return -ENOMEM;
	}
	if (klen)
		memcpy(out->key, key, klen);
	memcpy(out->val, val, vlen);
	out->klen = klen;
	out->vlen = vlen;
	out->flags = flags;
	out->found = true;
	return 0;
}

static int row_cb(void *ctx, const struct refs_row *row)
{
	struct ra_row *out = ctx;

	out->err = row_copy(out, row->key, row->key_len, row->val,
			    row->val_len, row->flags);
	return REFS_ITER_STOP;
}

/*
 * The key a path element is looked up with in a table of schema @holder:
 * in a record table the element lacks the 8-byte prefix, which the key
 * order does not compare (refs_wns_rec_key_cmp(): +4, the part offset,
 * compares last and is 0 here)
 */
static u8 *lookup_key(u32 holder, const struct ra_elt *e, u16 *klen)
{
	u32 pre = rec_schema(holder) ? RA_PREFIX : 0;
	u8 *k;

	if (e->klen > U16_MAX - pre)
		return NULL;
	k = refs_zalloc(e->klen + pre);
	if (!k)
		return NULL;
	memcpy(k + pre, e->key, e->klen);
	*klen = e->klen + pre;
	return k;
}

/* The root of an object's tree as the transaction sees it (F-OBJ-010) */
static int obj_root(struct refs_wtx *tx, u64 id, struct refs_pageref *root)
{
	struct refs_object ob;
	struct refs_row row = {};
	u8 key[REFS_OBJ_KEY_LEN];
	u8 *val = refs_alloc(RA_OBJ_VAL_MAX);
	u32 len;
	u16 flags;
	int ret;

	if (!val)
		return -ENOMEM;
	ret = refs_wobj_get(tx, id, val, RA_OBJ_VAL_MAX, &len, &flags);
	if (!ret) {
		refs_wobj_key(key, id);
		row.key = key;
		row.key_len = sizeof(key);
		row.val = val;
		row.val_len = len;
		row.flags = flags;
		ret = refs_obj_parse(&row, tx->pc->v->clusters_per_page, &ob);
	}
	if (!ret)
		*root = ob.root;
	refs_free(val);
	return ret;
}

/* A row of a paged table as the transaction sees it (dirty pages first) */
static int find_paged(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		      const struct refs_pageref *root, const u8 *key, u16 klen,
		      struct ra_row *out)
{
	struct refs_tree_step *steps;
	struct refs_wnode leaf;
	u32 depth, pos;
	bool found;
	int ret;

	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, tbl, root, key, klen, steps, REFS_MAX_DEPTH,
			    &depth, &found);
	if (!ret)
		ret = refs_wtx_load(tx, tbl, &steps[depth - 1].ref, depth == 1,
				    &leaf);
	if (!ret) {
		ret = refs_wnode_search(&leaf, key, klen, &pos, &found);
		if (!ret && found)
			ret = row_copy(out, leaf.rows[pos].key,
				       leaf.rows[pos].key_len,
				       leaf.rows[pos].val,
				       leaf.rows[pos].val_len,
				       leaf.rows[pos].flags);
		refs_wnode_release(&leaf);
	}
	refs_free(steps);
	return ret;
}

/* The reader's view of an embedded table held in @val */
static void emb_tree(struct refs_tree *t, struct refs_wtx *tx, u64 holder,
		     u32 schema, const u16 *upcase, const u8 *val, u32 vlen)
{
	bool compact;

	memset(t, 0, sizeof(*t));
	t->pc = tx->pc;
	t->cmap = tx->cmap;
	t->table_id = holder;	/* child pages carry the holder's ID, F-REC-008 */
	t->emb = val;
	t->emb_len = vlen;
	tbl_order(schema, upcase, &t->cmp, &t->cmp_ctx, &compact);
	t->compact = compact;
}

/*
 * An embedded table must be a root of the element's schema; a leaf, except
 * a stream table in a record, whose pages below the root are edited
 * through the transaction and named by slots (rec_slots())
 */
static int emb_check_ml(const struct refs_tree *t, u32 schema, bool ml)
{
	struct refs_page *pg;
	int ret = refs_tree_root(t, &pg);

	if (ret)
		return ret;
	if (pg->schema != schema)
		ret = -EMEDIUMTYPE;
	else if (pg->level && !stream_schema(schema) && !ml)
		ret = -EOPNOTSUPP;
	refs_page_put(pg);
	return ret;
}

/*
 * The leaf rows of a table as the transaction sees it: the root in the
 * value, the pages below through the transaction's load (refs_wtree_tx_ops),
 * which reads the pages changed earlier in this transaction too; counts
 * the pages below and the rows on the way
 */
struct ra_walk {
	struct ra_ctx *c;
	const struct refs_tree *t;
	struct refs_wtree_tx wctx;
	refs_row_fn fn;
	void *ctx;
	u64 pages;
	u64 rows;
	bool drop;		/* each page below goes back (drop_emb()) */
};

static int tx_rows(struct ra_walk *w, struct refs_page *pg, u32 depth)
{
	u32 cpp = w->c->tx->pc->v->clusters_per_page, i;
	struct refs_row row;
	int ret = 0;

	if (depth > REFS_MAX_DEPTH)
		return -EIO;
	for (i = 0; !ret && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_page *ch = NULL;

		refs_page_row(pg, i, &row);
		if (!pg->level) {
			w->rows++;
			if (w->fn && w->fn(w->ctx, &row) == REFS_ITER_STOP)
				return 1;
			continue;
		}
		ret = refs_pageref_parse(row.val, row.val_len,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (!ret)
			ret = refs_wtree_tx_ops.load(&w->wctx, w->t, &ref,
						     refs_tree_page_flags(w->t),
						     &ch);
		if (!ret) {
			w->pages++;
			ret = tx_rows(w, ch, depth + 1);
		}
		if (ch)
			refs_page_put(ch);
		if (!ret && w->drop) {
			refs_wtx_unslot_page(w->c->tx, w->t->table_id, &ref);
			ret = refs_wtx_drop(w->c->tx, w->t->table_id, &ref);
		}
	}
	return ret;
}

static int tx_walk(struct ra_walk *w)
{
	struct refs_page rp = {};
	int ret;

	w->wctx.tx = w->c->tx;
	w->wctx.table_id = w->t->table_id;
	w->wctx.own = NULL;
	ret = refs_node_embedded(&rp, w->t->emb, w->t->emb_len,
				 w->t->table_id, refs_tree_page_flags(w->t));
	if (!ret)
		ret = tx_rows(w, &rp, 0);
	return ret < 0 ? ret : 0;
}

/*
 * The pages a deleted row takes along: every page below the embedded
 * table in its value, at any depth, and the pages below the tables in
 * that table's leaf rows (a record's stream table with pages below), go
 * back to the allocator; the root goes with the row. F-WR-087 (V): on
 * 3.1 and 3.2 every file record has a leaf page of its own and deleting
 * the file frees it; F-WR-119 (V): removing a table frees every page of
 * it. The log names none of these pages (F-LOG-012: 0x02 deletes the row),
 * so the replay frees them as the writer does (refs_wns.c drop_below()).
 * A page an earlier record of the replay wrote is seen through the
 * transaction and goes back at once.
 */
struct ra_drop {
	struct ra_ctx *c;
	u64 holder;
	u32 depth;
	int err;
};

static int drop_emb(struct ra_ctx *c, u64 holder, const u8 *val, u32 vlen,
		    u32 depth);

static int drop_row_cb(void *ctx, const struct refs_row *row)
{
	struct ra_drop *d = ctx;

	d->err = drop_emb(d->c, d->holder, row->val, row->val_len,
			  d->depth + 1);
	return d->err ? REFS_ITER_STOP : 0;
}

static int drop_emb(struct ra_ctx *c, u64 holder, const u8 *val, u32 vlen,
		    u32 depth)
{
	struct ra_drop d = { .c = c, .holder = holder, .depth = depth };
	struct ra_walk w = { .c = c, .drop = true };
	struct refs_page rp = {};
	struct refs_tree t;
	int ret;

	if (depth > REFS_MAX_DEPTH)
		return -EIO;
	/* a value that holds no table (emb_level()'s test) */
	if (vlen < RA_AREA || refs_le16(val + 4) != 0x28 ||
	    refs_node_embedded(&rp, val, vlen, holder, REFS_PAGE_COMPACT))
		return 0;
	/* a stream table's leaf rows are extents, which hold no table */
	if (!stream_schema(rp.schema)) {
		w.fn = drop_row_cb;
		w.ctx = &d;
	} else if (!rp.level) {
		return 0;
	}
	emb_tree(&t, c->tx, holder, rp.schema, c->upcase, val, vlen);
	w.t = &t;
	ret = tx_walk(&w);
	return ret ? ret : d.err;
}

struct ra_find {
	const struct refs_tree *t;
	const u8 *key;
	u16 klen;
	struct ra_row *out;
};

static int find_cb(void *ctx, const struct refs_row *row)
{
	struct ra_find *f = ctx;
	int res;

	if (f->t->cmp(f->t->cmp_ctx, row->key, row->key_len, f->key, f->klen,
		      &res) || res)
		return 0;
	return row_cb(f->out, row);
}

/*
 * The row @key of the embedded table @t as the transaction sees it: a leaf
 * root through the reader, a root with pages below (a multi-level record)
 * through its rows read with the transaction's load, which sees the pages
 * an earlier record of the replay wrote
 */
static int emb_lookup(struct ra_ctx *c, const struct refs_tree *t,
		      const u8 *key, u16 klen, struct ra_row *out)
{
	struct ra_find f = { .t = t, .key = key, .klen = klen, .out = out };
	struct ra_walk w = { .c = c, .t = t, .fn = find_cb, .ctx = &f };
	struct refs_page rp = {};
	int ret;

	ret = refs_node_embedded(&rp, t->emb, t->emb_len, t->table_id,
				 refs_tree_page_flags(t));
	if (ret)
		return ret;
	if (!rp.level)
		ret = refs_tree_lookup(t, key, klen, row_cb, out, NULL);
	else
		ret = tx_walk(&w);
	if (ret == -ENOENT || (!ret && !out->found))
		return -ENOENT;
	return ret ? ret : out->err;
}

/* The row @key of the embedded table @val */
static int emb_find(struct ra_ctx *c, u64 holder, u32 schema, const u8 *val,
		    u32 vlen, const u8 *key, u16 klen, struct ra_row *out)
{
	struct refs_tree t;
	int ret;

	emb_tree(&t, c->tx, holder, schema, c->upcase, val, vlen);
	ret = emb_check_ml(&t, schema, c->ml_rec && rec_schema(schema));
	if (ret)
		return ret;
	return emb_lookup(c, &t, key, klen, out);
}

typedef int (*ra_edit_fn)(struct ra_ctx *c, struct refs_wtree *wt, void *arg);

/*
 * Edit the embedded table in @in's value (schema @schema, of object
 * @holder) with @fn; the new value in @out. The result must stay a leaf
 * root (the slots of 034's multi-level records are not taken over). The
 * room the value may take follows @in's key (F-WR-114 part 2).
 */
static int emb_edit(struct ra_ctx *c, u64 holder, u32 schema,
		    const struct ra_row *in, ra_edit_fn fn, void *arg,
		    struct ra_row *out)
{
	const u8 *val = in->val;
	u32 vlen = in->vlen;
	struct refs_wtree_tx wctx;
	struct refs_wtree *wt;
	struct refs_tree t;
	int ret;

	emb_tree(&t, c->tx, holder, schema, c->upcase, val, vlen);
	ret = emb_check_ml(&t, schema, c->ml_rec && rec_schema(schema));
	if (ret)
		return ret;
	wt = refs_zalloc(sizeof(*wt));
	if (!wt)
		return -ENOMEM;
	if (stream_schema(schema) || (c->ml_rec && rec_schema(schema))) {
		/* counted through the transaction (refs_wtree_open() reads) */
		struct ra_walk w = { .c = c, .t = &t };

		ret = tx_walk(&w);
		if (!ret)
			ret = refs_wtree_open_counted(wt, &t, c->pol, w.pages,
						      w.rows);
	} else {
		ret = refs_wtree_open(wt, &t, c->pol);
	}
	if (!ret) {
		wt->upcase = c->upcase;
		refs_wtree_emb_key(wt, in->klen);
		ret = refs_wtree_attach(wt, &wctx, c->tx);
	}
	if (!ret)
		ret = fn(c, wt, arg);
	if (!ret && !wt->emb) {
		ret = row_copy(out, NULL, 0, val, vlen, 0);
	} else if (!ret) {
		struct refs_tree nt;

		emb_tree(&nt, c->tx, holder, schema, c->upcase, wt->emb,
			 wt->emb_len);
		ret = emb_check_ml(&nt, schema,
				   c->ml_rec && rec_schema(schema));
		if (!ret)
			ret = row_copy(out, NULL, 0, wt->emb, wt->emb_len, 0);
	}
	refs_wtree_close(wt);
	refs_free(wt);
	return ret;
}

/*
 * Replace the value of the stored row @row with @val. A row of a record's
 * table (@attr) is an attribute: its key's 8-byte prefix holds the
 * value's total length and the part's offset (F-REC-027, V: on every image
 * a value of one row has offset 0 and total = its length). A table inside
 * it that changed length (a 3.14 record grows in place) takes the new
 * total along, as the ordinary write path's rows do; a value of several
 * parts is refused.
 */
static int put_row(struct refs_wtree *wt, const struct ra_row *row,
		   const u8 *val, u32 vlen, bool attr)
{
	u8 *key;
	int ret;

	if (!attr || vlen == row->vlen)
		return refs_wtree_update(wt, row->key, row->klen, val, vlen,
					 row->flags);
	if (row->klen < RA_PREFIX || refs_le32(row->key) != row->vlen ||
	    refs_le32(row->key + 4))
		return -EOPNOTSUPP;
	key = refs_alloc(row->klen);
	if (!key)
		return -ENOMEM;
	memcpy(key, row->key, row->klen);
	refs_put_le32(key, vlen);
	ret = refs_wtree_update_key(wt, key, row->klen, val, vlen,
				    row->flags);
	refs_free(key);
	return ret;
}

/* Replace the value of the row @arg (its stored key; put_row()) */
struct ra_put {
	const struct ra_row *row;
	const u8 *val;
	u32 vlen;
	bool attr;
};

static int put_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	const struct ra_put *pu = arg;

	return put_row(wt, pu->row, pu->val, pu->vlen, pu->attr);
}

static int obj_open(struct ra_ctx *c, const struct ra_elt *e,
		    struct ra_obj *o)
{
	bool compact;
	int ret;

	if (e->holder != REFS_SCHEMA_OBJECT || e->klen != REFS_OBJ_KEY_LEN ||
	    refs_le64(e->key + REFS_OBJ_KEY_HI_OFF))
		return -EMEDIUMTYPE;
	o->id = refs_le64(e->key + REFS_OBJ_KEY_ID_OFF);
	if (!tbl_order(e->schema, c->upcase, &o->tbl.cmp, &o->tbl.cmp_ctx,
		       &compact) || compact)
		return -EOPNOTSUPP;
	o->tbl.table_id = o->id;
	o->tbl.schema = e->schema;
	ret = obj_root(c->tx, o->id, &o->root);
	if (ret)
		return ret;
	ret = refs_wobj_tree_open(c->tx, &o->tbl, c->tx->cmap, &o->root,
				  c->pol, &o->t, &o->wt, &o->ctx, c->upcase);
	if (ret)
		return ret;
	if (o->wt.schema != e->schema) {
		refs_wtree_close(&o->wt);
		return -EMEDIUMTYPE;
	}
	return 0;
}

static int chg_add(struct ra_ctx *c, u64 id)
{
	u32 i;

	for (i = 0; i < c->nchg; i++)
		if (c->chg[i] == id)
			return 0;
	if (c->nchg == c->chgcap) {
		u32 cap = c->chgcap ? 2 * c->chgcap : 32;
		u64 *n = refs_alloc((size_t)cap * sizeof(*n));

		if (!n)
			return -ENOMEM;
		if (c->nchg)
			memcpy(n, c->chg, c->nchg * sizeof(*n));
		refs_free(c->chg);
		c->chg = n;
		c->chgcap = cap;
	}
	c->chg[c->nchg++] = id;
	return 0;
}

static void chg_drop(struct ra_ctx *c, u64 id)
{
	u32 i;

	for (i = 0; i < c->nchg; i++)
		if (c->chg[i] == id) {
			c->chg[i] = c->chg[--c->nchg];
			return;
		}
}

static void tgt_close(struct ra_tgt *tg)
{
	u32 i;

	if (tg->open)
		refs_wtree_close(&tg->o.wt);
	tg->open = false;
	for (i = 0; i < RA_MAX_PATH; i++)
		row_free(&tg->lv[i]);
}

/*
 * A new object for a one-element OpenTable (G-02): an empty table of the
 * element's schema (directories only, F-LOG-019: a create opens the
 * folder's table that way), its object-table row with the 8-byte payload
 * a directory row has (set by the 0x10 that follows, F-OBJ-011)
 */
static int obj_create(struct ra_ctx *c, const struct ra_elt *e)
{
	const struct refs_wobj_policy *wp;
	struct refs_wbulk wb = {};
	struct refs_wtree_tx wtc = {};
	struct refs_wobjrow orow = {};
	struct refs_pageref root;
	u64 id, pages, rows;
	int ret;

	if (e->schema != REFS_SCHEMA_DIRECTORY ||
	    e->holder != REFS_SCHEMA_OBJECT || e->klen != REFS_OBJ_KEY_LEN ||
	    refs_le64(e->key + REFS_OBJ_KEY_HI_OFF))
		return -EOPNOTSUPP;
	id = refs_le64(e->key + REFS_OBJ_KEY_ID_OFF);
	if (id < REFS_WOBJ_ID_FLOOR)
		return -EOPNOTSUPP;
	ret = refs_wobj_policy_get(refs_wver_key(c->tx->pc->v), &wp);
	if (ret)
		return ret;
	wtc.tx = c->tx;
	wtc.table_id = id;
	wb.v = c->tx->pc->v;
	wb.ops = &refs_wtree_tx_ops;
	wb.ops_ctx = &wtc;
	wb.table_id = id;
	wb.schema = REFS_SCHEMA_DIRECTORY;
	wb.cmp = refs_ns_key_cmp;
	wb.cmp_ctx = c->upcase;
	wb.upcase = c->upcase;
	ret = refs_wtree_bulk(&wb, NULL, 0, &root, &pages, &rows);
	if (ret)
		return ret;
	orow.id = id;
	orow.lsn = c->p->win.end_lsn;
	orow.root = root;
	orow.has_payload = true;
	ret = refs_wobj_add(c->tx, &orow, 0);
	if (!ret)
		ret = refs_wobj_set_root(c->tx, id, &root);
	if (!ret)
		ret = chg_add(c, id);
	if (!ret && id > c->max_new)
		c->max_new = id;
	return ret;
}

/*
 * An empty embedded table for the last level of an OpenTable (G-02): the
 * value and the row flags the ordinary write path gives it (records:
 * refs_wrec_build(); stream tables: refs_wdata_empty_table(), with the
 * record's integrity attribute)
 */
static int emb_new(struct ra_ctx *c, u64 holder, const struct ra_elt *e,
		   const struct ra_row *parent, struct ra_row *out)
{
	const struct refs_vbr *v = c->tx->pc->v;
	u8 *val = refs_zalloc(RA_EMB_MAX);
	bool intg = false;
	u32 len, pre = rec_schema(e->holder) ? RA_PREFIX : 0;
	u8 *key;
	int ret;

	if (!val)
		return -ENOMEM;
	if (stream_schema(e->schema) && rec_schema(e->holder)) {
		if (parent && parent->vlen >= RA_SI_ATTR + 4)
			intg = refs_le32(parent->val + RA_SI_ATTR) &
			       REFS_WREC_ATTR_INTEGRITY;
		ret = refs_wdata_empty_table(v, e->schema, intg, val,
					     RA_EMB_MAX, &len);
	} else if (rec_schema(e->schema) &&
		   e->holder == REFS_SCHEMA_DIRECTORY) {
		ret = refs_wrec_build(v, holder, e->schema, 0, NULL, NULL, 0,
				      val, RA_EMB_MAX, &len);
	} else {
		ret = -EOPNOTSUPP;
	}
	if (ret) {
		refs_free(val);
		return ret;
	}
	key = refs_zalloc(e->klen + pre);
	if (!key) {
		refs_free(val);
		return -ENOMEM;
	}
	/* a record table row's prefix: u32 its value length (refs_wdata.c) */
	if (pre)
		refs_put_le32(key, len);
	memcpy(key + pre, e->key, e->klen);
	out->key = key;
	out->klen = e->klen + pre;
	out->val = val;
	out->vlen = len;
	out->flags = refs_wver_rf34(refs_wver_key(v)) ? 0 : REFS_ROW_FLAG_EMBEDDED;
	out->found = true;
	return 0;
}

static int ins_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	const struct ra_row *row = arg;

	return refs_wtree_insert(wt, row->key, row->klen, row->val, row->vlen,
				 row->flags);
}

static int del_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	const struct ra_row *row = arg;

	return refs_wtree_delete(wt, row->key, row->klen);
}

/* The schema of a row value that is an index root, 0 for another value */
static u32 rec_row_schema(const struct ra_row *row)
{
	if (row->vlen < RA_AREA || refs_le16(row->val + 4) != 0x28)
		return 0;
	return refs_le32(row->val + 0x0C);
}

/* One slot of a record row: the leaf of the object's tree that holds it */
static int rec_slot(struct ra_ctx *c, struct ra_obj *o, const u8 *key,
		    u16 klen, u32 voff, const struct refs_pageref *ref,
		    struct refs_tree_step **steps, u32 *depth)
{
	struct refs_pageref root;
	bool found;
	int ret;

	if (!*steps) {
		*steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(**steps));
		if (!*steps)
			return -ENOMEM;
		ret = obj_root(c->tx, o->id, &root);
		if (!ret)
			ret = refs_wtx_path(c->tx, &o->tbl, &root, key, klen,
					    *steps, REFS_MAX_DEPTH, depth,
					    &found);
		if (!ret && !found)
			ret = -EIO;
		if (ret) {
			refs_free(*steps);
			*steps = NULL;
			return ret;
		}
	}
	return refs_wtx_slot(c->tx, o->id, &(*steps)[*depth - 1].ref, key,
			     klen, voff, ref, false);
}

/*
 * The slots of a stream table with pages below held in @val, which sits at
 * @base inside the value of the row @key: every reference in its root to a
 * page of this transaction. @page names the record page (dirty) that holds
 * the row; without it the row is the record's in the object's tree
 * (rec_slot()). Another value gets none.
 */
static int stream_slots(struct ra_ctx *c, struct ra_obj *o,
			const struct refs_pageref *page, const u8 *key,
			u16 klen, u32 base, const u8 *val, u32 vlen,
			struct refs_tree_step **steps, u32 *depth)
{
	u32 cpp = c->tx->pc->v->clusters_per_page, j;
	struct refs_page sp = {};
	struct refs_row inner;
	int ret = 0;

	if (vlen < RA_AREA || refs_le16(val + 4) != 0x28 || !refs_le32(val))
		return 0;
	if (refs_node_embedded(&sp, val, vlen, o->id, REFS_PAGE_COMPACT) ||
	    !sp.level || !stream_schema(sp.schema))
		return 0;
	for (j = 0; !ret && j < sp.nrows; j++) {
		struct refs_pageref ref;
		u32 voff;

		refs_page_row(&sp, j, &inner);
		if (inner.val_len < REFS_REF_ROW_SIZE ||
		    refs_pageref_parse(inner.val, REFS_REF_ROW_SIZE,
				       REFS_REF_ROW_SIZE, cpp, &ref) ||
		    !refs_wtx_peek(c->tx, o->id, &ref))
			continue;
		voff = base + (u32)(inner.val - val);
		if (page)
			ret = refs_wtx_slot(c->tx, o->id, page, key, klen, voff,
					    &ref, false);
		else
			ret = rec_slot(c, o, key, klen, voff, &ref, steps,
				       depth);
	}
	return ret;
}

/*
 * The pages of a record with pages below that this transaction changed,
 * from @ref down: a leaf row that holds a stream table forgets its slots
 * (an edit moves the references inside the value), and one with pages
 * below gets them again (stream_slots()). The ordinary writer's
 * table_slots_ml() (refs_wns.c) registers the same slots. A page the
 * transaction did not change names no page of it.
 */
static int rec_page_slots(struct ra_ctx *c, struct ra_obj *o,
			  const struct refs_pageref *ref, u32 depth)
{
	const struct refs_wnode *n = refs_wtx_peek(c->tx, o->id, ref);
	u32 cpp = c->tx->pc->v->clusters_per_page, i;
	int ret = 0;

	if (!n)
		return 0;
	if (depth > REFS_MAX_DEPTH)
		return -EIO;
	for (i = 0; !ret && i < n->nrows; i++) {
		const struct refs_wrow *r = &n->rows[i];
		struct refs_pageref child;

		if (n->level) {
			if (r->val_len < REFS_REF_ROW_SIZE ||
			    refs_pageref_parse(r->val, r->val_len,
					       REFS_REF_ROW_SIZE, cpp, &child))
				continue;
			ret = rec_page_slots(c, o, &child, depth + 1);
			continue;
		}
		if (r->val_len < RA_AREA || refs_le16(r->val + 4) != 0x28)
			continue;
		refs_wtx_unslot(c->tx, o->id, r->key, r->key_len);
		ret = stream_slots(c, o, ref, r->key, r->key_len, 0, r->val,
				   r->val_len, NULL, NULL);
	}
	return ret;
}

/*
 * The slots of a record row of the object's tree (spec 034's rule for
 * multi-level stream tables in a record): every reference to a page of
 * this transaction inside the record value, in the inner rows of an
 * embedded stream table, is patched with the page's digest at the commit
 * (refs_wtx_slot()). The record's earlier slots go first: an edit moves
 * the references inside the value. A record with pages below gets slots
 * for the references in its root, and its changed pages theirs
 * (rec_page_slots()).
 */
static int rec_slots(struct ra_ctx *c, struct ra_obj *o, u32 schema,
		     const u8 *key, u16 klen, const u8 *rec, u32 rlen)
{
	u32 cpp = c->tx->pc->v->clusters_per_page, i;
	struct refs_tree_step *steps = NULL;
	struct refs_page rp = {};
	struct refs_row row;
	u32 depth = 0;
	int ret;

	refs_wtx_unslot(c->tx, o->id, key, klen);
	if (!rec_schema(schema))
		return 0;
	ret = refs_node_embedded(&rp, rec, rlen, o->id, 0);
	if (ret)
		return ret;
	if (rp.level && !c->ml_rec)
		return -EOPNOTSUPP;
	/* a record with pages below: the references in its root */
	for (i = 0; !ret && rp.level && i < rp.nrows; i++) {
		struct refs_pageref ref;

		refs_page_row(&rp, i, &row);
		if (row.val_len < REFS_REF_ROW_SIZE ||
		    refs_pageref_parse(row.val, REFS_REF_ROW_SIZE,
				       REFS_REF_ROW_SIZE, cpp, &ref) ||
		    !refs_wtx_peek(c->tx, o->id, &ref))
			continue;
		ret = rec_slot(c, o, key, klen, (u32)(row.val - rec), &ref,
			       &steps, &depth);
		if (!ret)
			ret = rec_page_slots(c, o, &ref, 1);
	}
	/* a leaf record: its stream tables with pages below */
	for (i = 0; !ret && !rp.level && i < rp.nrows; i++) {
		refs_page_row(&rp, i, &row);
		ret = stream_slots(c, o, NULL, key, klen, (u32)(row.val - rec),
				   row.val, row.val_len, &steps, &depth);
	}
	refs_free(steps);
	return ret;
}

/* The level of the index root a row value holds; 0 for another value */
static u32 emb_level(const u8 *val, u32 vlen)
{
	struct refs_page rp = {};

	if (vlen < RA_AREA || refs_le16(val + 4) != 0x28)
		return 0;
	/*
	 * a stream table's rows are compact (F-REC-063); the flag allows
	 * them, it does not ask for them (no error logged for a stream table)
	 */
	if (refs_node_embedded(&rp, val, vlen, 0, REFS_PAGE_COMPACT))
		return 0;
	return rp.level;
}

/*
 * Store a new value of level @lvl's table up the path: @cur replaces
 * tg->lv[@lvl] in the table of level @lvl - 1 and so on up to the object's
 * tree, which is stored in its object-table row
 */
static int store_up(struct ra_ctx *c, struct ra_tgt *tg, u32 lvl,
		    struct ra_row *cur)
{
	const struct ra_path *pa = tg->pa;
	u32 i;
	int ret = 0;

	/*
	 * a table with pages below inside a record with pages below: the
	 * references of a stream table in one of the record's pages get
	 * their slots (rec_slots()); one deeper down (a table inside such a
	 * stream table) would need slots in the stream table's pages, refused
	 */
	if (lvl > 2 && emb_level(tg->lv[1].val, tg->lv[1].vlen) &&
	    emb_level(cur->val, cur->vlen))
		return -EOPNOTSUPP;
	for (i = lvl; !ret && i > 1; i--) {
		struct ra_row up = {};
		struct ra_put pu = { &tg->lv[i], cur->val, cur->vlen,
				     rec_schema(pa->e[i - 1].schema) };

		ret = emb_edit(c, tg->o.id, pa->e[i - 1].schema,
			       &tg->lv[i - 1], put_fn, &pu, &up);
		row_free(cur);
		*cur = up;
	}
	if (!ret && lvl >= 1)
		ret = put_row(&tg->o.wt, &tg->lv[1], cur->val, cur->vlen,
			      rec_schema(pa->e[0].schema));
	if (!ret)
		ret = refs_wtree_store_obj(&tg->o.wt, tg->o.id);
	if (!ret && lvl >= 1)
		ret = rec_slots(c, &tg->o, tg->pa->e[1].schema, tg->lv[1].key,
				tg->lv[1].klen, cur->val, cur->vlen);
	if (!ret)
		ret = chg_add(c, tg->o.id);
	return ret;
}

/*
 * Insert or delete row @row in the table of level @lvl (0: the object's
 * tree), and store the change up the path
 */
static int row_at(struct ra_ctx *c, struct ra_tgt *tg, u32 lvl,
		  ra_edit_fn fn, struct ra_row *row)
{
	struct ra_row cur = {};
	int ret;

	if (!lvl) {
		if (fn == del_fn)
			refs_wtx_unslot(c->tx, tg->o.id, row->key, row->klen);
		ret = fn(c, &tg->o.wt, row);
		if (!ret && fn == ins_fn)
			ret = rec_slots(c, &tg->o, tg->pa->e[0].schema == REFS_SCHEMA_DIRECTORY &&
					row->vlen ? rec_row_schema(row) : 0,
					row->key, row->klen, row->val, row->vlen);
		if (!ret)
			ret = refs_wtree_store_obj(&tg->o.wt, tg->o.id);
		if (!ret)
			ret = chg_add(c, tg->o.id);
		return ret;
	}
	ret = emb_edit(c, tg->o.id, tg->pa->e[lvl].schema, &tg->lv[lvl], fn,
		       row, &cur);
	if (!ret)
		ret = store_up(c, tg, lvl, &cur);
	row_free(&cur);
	return ret;
}

/*
 * 0x00 on a row that holds no table yet: on 3.4 a create inserts the data
 * row with a zeroed value of the table's length (0x01 with a zero tail),
 * then opens it with 0x00, which creates the table in it (F-LOG-019 G-02:
 * the root equals the ordinary write path's, refs_wdata_empty_table()).
 * A row that is a root of the element's schema is opened as it is.
 */
static int placeholder(struct ra_ctx *c, struct ra_tgt *tg, u32 i)
{
	const struct ra_elt *e = &tg->pa->e[i];
	struct ra_row nr = {}, cur = {};
	struct ra_put pu;
	int ret;

	/* an index root: its header offset and fixed size (F-BTREE-016/017) */
	if (tg->lv[i].vlen < RA_AREA || refs_le32(tg->lv[i].val) ||
	    refs_le16(tg->lv[i].val + 4))
		return 0;
	if (!stream_schema(e->schema) || !rec_schema(e->holder) || i < 2)
		return -EOPNOTSUPP;
	ret = emb_new(c, tg->o.id, e, &tg->lv[i - 1], &nr);
	if (!ret && nr.vlen != tg->lv[i].vlen)
		ret = -EOPNOTSUPP;
	if (!ret) {
		pu = (struct ra_put){ &tg->lv[i], nr.val, nr.vlen,
				      rec_schema(tg->pa->e[i - 1].schema) };
		ret = emb_edit(c, tg->o.id, tg->pa->e[i - 1].schema,
			       &tg->lv[i - 1], put_fn, &pu, &cur);
	}
	if (!ret)
		ret = store_up(c, tg, i - 1, &cur);
	if (!ret) {
		refs_free(tg->lv[i].val);
		tg->lv[i].val = nr.val;
		nr.val = NULL;
	}
	row_free(&cur);
	row_free(&nr);
	return ret;
}

/*
 * Resolve @pa: open the object's tree and find the rows of levels 1 to
 * n - 1. With @create, a missing last level is created (0x00, F-LOG-016:
 * only the last level, every level above must exist).
 *
 * Return: 0; -ENOENT for a missing level; -EOPNOTSUPP, -EMEDIUMTYPE for a
 * table this pass does not edit; or an error.
 */
static int resolve(struct ra_ctx *c, const struct ra_path *pa, bool create,
		   struct ra_tgt *tg)
{
	u32 d = pa->n, i;
	int ret;

	memset(tg, 0, sizeof(*tg));
	tg->pa = pa;
	tg->d = d;
	if (!d)
		return -EINVAL;
	ret = obj_open(c, &pa->e[0], &tg->o);
	if (ret == -ENOENT && create && d == 1) {
		ret = obj_create(c, &pa->e[0]);
		if (!ret)
			ret = obj_open(c, &pa->e[0], &tg->o);
	}
	if (ret)
		return ret;
	tg->open = true;
	for (i = 1; i < d; i++) {
		const struct ra_elt *e = &pa->e[i];
		u16 kl = 0;
		u8 *k;

		if (e->holder != pa->e[i - 1].schema)
			return -EMEDIUMTYPE;
		k = lookup_key(e->holder, e, &kl);
		if (!k)
			return -ENOMEM;
		if (i == 1)
			ret = find_paged(c->tx, &tg->o.tbl, &tg->o.root, k, kl,
					 &tg->lv[1]);
		else
			ret = emb_find(c, tg->o.id, pa->e[i - 1].schema,
				       tg->lv[i - 1].val, tg->lv[i - 1].vlen,
				       k, kl, &tg->lv[i]);
		refs_free(k);
		if (!ret && !tg->lv[i].found)
			ret = -ENOENT;
		if (!ret && create && i == d - 1)
			ret = placeholder(c, tg, i);
		if (ret == -ENOENT && create && i == d - 1) {
			struct ra_row nr = {};

			row_free(&tg->lv[i]);
			ret = emb_new(c, tg->o.id, e,
				      i > 1 ? &tg->lv[i - 1] : NULL, &nr);
			if (!ret)
				ret = row_at(c, tg, i - 1, ins_fn, &nr);
			if (!ret)
				tg->lv[i] = nr;
			else
				row_free(&nr);
			/* the levels above were stored: read them again */
			if (!ret) {
				const struct ra_path *p2 = pa;

				tgt_close(tg);
				return resolve(c, p2, false, tg);
			}
		}
		if (ret)
			return ret;
	}
	return 0;
}

/* ---- row records: 0x01, 0x02, 0x03 ------------------------------------ */

struct ra_rowop {
	const struct refs_mlog_rec *r;
	bool tset;	/* the table-set row fix (F-LOG-019) */
	const struct ra_row *old;	/* 0x03: the stored row */
};

/*
 * 0x01: the row value is value 1 plus the zero tail of value 2 (F-LOG-019)
 * and the row flags of value 3 (2 bytes, or 4 zero bytes, G-20) AND 0x3:
 * its bit 0x4 is the driver's in-memory descriptor bit, never stored (a
 * logged 0x4 gives 0, 0x5 gives 0x1; F-LOG-019 fifth pass, G-28). On a 3.7
 * or 3.14 create the 40-byte table-set row (key type 0x0E,
 * refs_attr_set_header(): the unnamed stream's and, on 3.14, each named
 * stream's 0x200 set) gets byte +0 = 1 and u32 +8 = 1 where the logged
 * value has 0 (F-LOG-019: Windows' replayed images and its ordinary write
 * path hold them)
 */
static int insert_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	const struct ra_rowop *op = arg;
	const struct refs_mlog_rec *r = op->r;
	const u8 *key, *v1, *v;
	u32 klen, l1, len, tail = 0;
	u16 rflags = 0;
	u8 *nv;
	int ret;

	if (refs_mlog_value(r, 0, &key, &klen) || !klen || klen > U16_MAX ||
	    refs_mlog_value(r, 1, &v1, &l1))
		return -EINVAL;
	if (r->nval > 2) {
		if (refs_mlog_value(r, 2, &v, &len) || len != 4)
			return -EINVAL;
		tail = refs_le32(v);
	}
	if (r->nval > 3) {
		if (refs_mlog_value(r, 3, &v, &len) || (len != 2 && len != 4))
			return -EINVAL;
		rflags = refs_le16(v) & RA_ROW_FLAGS;
	}
	if (tail > U16_MAX || l1 > U16_MAX - tail)
		return -EINVAL;
	nv = refs_zalloc(l1 + tail ? l1 + tail : 1);
	if (!nv)
		return -ENOMEM;
	memcpy(nv, v1, l1);
	if (op->tset && l1 + tail == RA_TSET_LEN && !nv[0] &&
	    !refs_le32(nv + 8)) {
		nv[0] = 1;
		refs_put_le32(nv + 8, 1);
	}
	ret = refs_wtree_insert(wt, key, klen, nv, l1 + tail, rflags);
	refs_free(nv);
	return ret;
}

static int delete_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	const struct ra_rowop *op = arg;
	const u8 *key;
	u32 klen;

	if (refs_mlog_value(op->r, 0, &key, &klen) || !klen || klen > U16_MAX)
		return -EINVAL;
	return refs_wtree_delete(wt, key, klen);
}

/*
 * 0x03: an in-place write (F-LOG-019 fifth pass, G-28): value 1 goes into
 * the existing value at byte offset value 2 (0 when absent); the row keeps
 * its length, its stored key (with the 8-byte prefix of attribute rows) and
 * its flags. Past the row's end is an error. A value 1 shorter than the
 * row at offset 0 changes only the first bytes (D, never seen in the lab):
 * it needs unverified=replay; a nonzero offset was gated by the analysis
 */
static int update_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	const struct ra_rowop *op = arg;
	const struct refs_mlog_rec *r = op->r;
	const struct ra_row *old = op->old;
	const u8 *v1, *v;
	u32 l1, len, off = 0;
	u8 *nv;
	int ret;

	if (refs_mlog_value(r, 1, &v1, &l1))
		return -EINVAL;
	if (r->nval > 2) {
		if (refs_mlog_value(r, 2, &v, &len) || len != 4)
			return -EINVAL;
		off = refs_le32(v);
	}
	if (off > old->vlen || l1 > old->vlen - off)
		return -ERANGE;
	if (!off && l1 != old->vlen &&
	    !(c->p->flags & REFS_REPLAY_UNVERIFIED))
		return fail(c, REFS_RWHY_UNVERIFIED, 1U << REFS_RLED_UPDOFF);
	nv = refs_alloc(old->vlen ? old->vlen : 1);
	if (!nv)
		return -ENOMEM;
	memcpy(nv, old->val, old->vlen);
	memcpy(nv + off, v1, l1);
	ret = refs_wtree_update(wt, old->key, old->klen, nv, old->vlen,
				old->flags);
	refs_free(nv);
	return ret;
}

/* The stored row @key of the embedded table @wt edits */
static int wt_lookup(struct ra_ctx *c, struct refs_wtree *wt, const u8 *key,
		     u16 klen, struct ra_row *old)
{
	struct refs_tree t;

	if (wt->emb) {
		t = *wt->t;
		t.emb = wt->emb;
		t.emb_len = wt->emb_len;
		return emb_lookup(c, &t, key, klen, old);
	}
	if (wt->t->emb)
		return emb_lookup(c, wt->t, key, klen, old);
	return -EINVAL;
}

/*
 * 0x02 in an embedded table: a row that holds a table with pages below
 * may sit in a record page with slots (rec_page_slots()); they go with it,
 * under its stored key, or the commit would look for the row
 */
static int delete_emb_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	const struct ra_rowop *op = arg;
	struct ra_row old = {};
	const u8 *key;
	u32 klen;
	int ret;

	if (refs_mlog_value(op->r, 0, &key, &klen) || !klen || klen > U16_MAX)
		return -EINVAL;
	ret = wt_lookup(c, wt, key, klen, &old);
	if (!ret && emb_level(old.val, old.vlen))
		refs_wtx_unslot(c->tx, wt->t->table_id, old.key, old.klen);
	row_free(&old);
	if (ret && ret != -ENOENT)
		return ret;
	return delete_fn(c, wt, arg);
}

static int rowrec_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	struct ra_rowop *op = arg;
	const struct refs_mlog_rec *r = op->r;
	struct ra_row old = {};
	const u8 *key;
	u32 klen;
	int ret;

	if (r->op == 0x01)
		return insert_fn(c, wt, op);
	if (r->op == 0x02)
		return delete_emb_fn(c, wt, op);
	if (refs_mlog_value(r, 0, &key, &klen) || !klen || klen > U16_MAX)
		return -EINVAL;
	ret = wt_lookup(c, wt, key, klen, &old);
	if (!ret) {
		op->old = &old;
		ret = update_fn(c, wt, op);
	}
	row_free(&old);
	return ret;
}

static int rec_rows(struct ra_ctx *c, struct ra_tgt *tg)
{
	const struct refs_mlog_rec *r = c->r;
	const struct ra_elt *last = &tg->pa->e[tg->d - 1];
	struct ra_rowop op = { .r = r };
	struct ra_row old = {}, cur = {};
	const u8 *key;
	u32 klen;
	int ret;

	op.tset = r->op == 0x01 && refs_wver_key(c->tx->pc->v) != 4 &&
		  (last->schema == REFS_SCHEMA_FILE_37 ||
		   last->schema == REFS_SCHEMA_FILE_314) &&
		  !refs_mlog_value(r, 0, &key, &klen) &&
		  klen > RA_PREFIX && klen <= U16_MAX &&
		  refs_attr_set_header(key + RA_PREFIX, klen - RA_PREFIX);
	if (tg->d > 1) {
		ret = emb_edit(c, tg->o.id, last->schema, &tg->lv[tg->d - 1],
			       rowrec_fn, &op, &cur);
		if (!ret)
			ret = store_up(c, tg, tg->d - 1, &cur);
		row_free(&cur);
		return ret;
	}
	/* the object's own (paged) tree */
	if (r->op == 0x03) {
		if (refs_mlog_value(r, 0, &key, &klen) || !klen ||
		    klen > U16_MAX)
			return -EINVAL;
		ret = find_paged(c->tx, &tg->o.tbl, &tg->o.root, key, klen,
				 &old);
		if (!ret && !old.found)
			ret = -ENOENT;
		if (!ret) {
			op.old = &old;
			ret = update_fn(c, &tg->o.wt, &op);
		}
		row_free(&old);
	} else if (r->op == 0x01) {
		ret = insert_fn(c, &tg->o.wt, &op);
	} else {
		/* the row's slots go with it (the stored key) */
		if (refs_mlog_value(r, 0, &key, &klen) || !klen ||
		    klen > U16_MAX)
			return -EINVAL;
		ret = find_paged(c->tx, &tg->o.tbl, &tg->o.root, key, klen,
				 &old);
		if (!ret && old.found)
			refs_wtx_unslot(c->tx, tg->o.id, old.key, old.klen);
		/* and the pages below the table in its value */
		if (!ret && old.found)
			ret = drop_emb(c, tg->o.id, old.val, old.vlen, 0);
		row_free(&old);
		if (!ret)
			ret = delete_fn(c, &tg->o.wt, &op);
	}
	if (!ret)
		ret = refs_wtree_store_obj(&tg->o.wt, tg->o.id);
	if (!ret)
		ret = chg_add(c, tg->o.id);
	return ret;
}

/* ---- the table root: 0x04, 0x0D, 0x1F, 0x20 --------------------------- */

static int root_put(u8 *val, u32 vlen, u32 off, const u8 *data, u32 len)
{
	u32 hdr;

	if (vlen < RA_AREA)
		return -ERANGE;
	hdr = refs_le32(val);
	if (hdr > vlen || off < RA_AREA || off > hdr || len > hdr - off)
		return -ERANGE;
	memcpy(val + off, data, len);
	return 0;
}

static int rec_root(struct ra_ctx *c, struct ra_tgt *tg)
{
	const struct refs_mlog_rec *r = c->r;
	const struct ra_elt *last = &tg->pa->e[tg->d - 1];
	struct ra_row cur = {};
	const u8 *v0, *v;
	u32 l0, len, off;
	int ret;

	if (tg->d < 2)
		return -EOPNOTSUPP;	/* a paged root: never seen */
	ret = row_copy(&cur, NULL, 0, tg->lv[tg->d - 1].val,
		       tg->lv[tg->d - 1].vlen, 0);
	if (ret)
		return ret;
	if (refs_mlog_value(r, 0, &v0, &l0)) {
		ret = -EINVAL;
		goto out;
	}
	switch (r->op) {
	case 0x04:
		/* the root area at value 1 (F-LOG-019) */
		off = 0;
		if (r->nval > 1) {
			if (refs_mlog_value(r, 1, &v, &len) || len != 4) {
				ret = -EINVAL;
				break;
			}
			off = refs_le32(v);
		}
		if (off > U16_MAX) {
			ret = -ERANGE;
			break;
		}
		ret = root_put(cur.val, cur.vlen, RA_AREA + off, v0, l0);
		break;
	case 0x0D: {
		/*
		 * u16 algorithm to root +0x16 (0xFFFF keeps it), flags bit 0 to
		 * bit 0x2 of root +0x08, nothing else; the root of an embedded
		 * table is its row value (F-LOG-012, D). The all-zero form on a
		 * root without integrity changes nothing (F-LOG-019, V); any
		 * change needs unverified=replay.
		 */
		u16 alg, oalg, w, nw;

		if (l0 < 8 || cur.vlen < RA_AREA) {
			ret = -EINVAL;
			goto out;
		}
		alg = refs_le16(v0);
		oalg = refs_le16(cur.val + RA_INTG_TYPE);
		w = refs_le16(cur.val + RA_INTG_FLAGS);
		/* a current algorithm of 0xFF or more is corruption */
		if (oalg >= RA_INTG_BAD) {
			ret = -EOPNOTSUPP;
			goto out;
		}
		nw = refs_le32(v0 + 4) & 1 ? w | RA_INTG_OFF : w & ~RA_INTG_OFF;
		if (alg == RA_INTG_KEEP)
			alg = oalg;
		if (alg == oalg && nw == w)
			goto out;
		if (!(c->p->flags & REFS_REPLAY_UNVERIFIED)) {
			ret = fail(c, REFS_RWHY_UNVERIFIED, 1U << REFS_RLED_INTEG);
			goto out;
		}
		refs_put_le16(cur.val + RA_INTG_TYPE, alg);
		refs_put_le16(cur.val + RA_INTG_FLAGS, nw);
		break;
	}
	case 0x1F:
		/* summary: value 0 to size and VDL, value 1 to allocated */
		if (!stream_schema(last->schema) ||
		    refs_le16(cur.val + RA_AREA_OFF) != RA_AREA ||
		    refs_le32(cur.val + RA_AREA + 4) != 0x28) {
			ret = -EOPNOTSUPP;
			break;
		}
		if (l0 == 8)
			ret = root_put(cur.val, cur.vlen, RA_SUM_SIZE, v0, 8) ?:
			      root_put(cur.val, cur.vlen, RA_SUM_VDL, v0, 8);
		if (!ret && !refs_mlog_value(r, 1, &v, &len) && len == 8)
			ret = root_put(cur.val, cur.vlen, RA_SUM_ALLOC, v, 8);
		/*
		 * values 3 and 4: flags set and cleared in the u16 at the
		 * area's +0x00; only 0x4 (encrypted) is logged (F-LOG-012, D;
		 * the analysis allows no other bit)
		 */
		if (!ret && !refs_mlog_value(r, 3, &v, &len) && len == 2) {
			u16 fl = refs_le16(cur.val + RA_AREA) | refs_le16(v);

			if (refs_mlog_value(r, 4, &v, &len) || len != 2) {
				ret = -EINVAL;
				break;
			}
			fl &= ~refs_le16(v);
			refs_put_le16(cur.val + RA_AREA, fl);
		}
		break;
	case 0x20:
		/* the user payload: root +0x50 (F-LOG-019) */
		if (!stream_schema(last->schema)) {
			ret = -EOPNOTSUPP;
			break;
		}
		ret = root_put(cur.val, cur.vlen, RA_USER, v0, l0);
		break;
	default:
		ret = -EINVAL;
	}
	if (!ret)
		ret = store_up(c, tg, tg->d - 1, &cur);
out:
	row_free(&cur);
	return ret;
}

/* ---- the extent rows of a stream table: 0x06 to 0x09, 0x0B ------------ */

static void runs_free(struct ra_runs *m)
{
	u32 i;

	for (i = 0; i < m->n; i++)
		refs_free(m->r[i].dig);
	refs_free(m->r);
	memset(m, 0, sizeof(*m));
}

/* Digest bytes of @n clusters; 0 without the volume's geometry */
static u64 dig_len(const struct ra_ctx *c, u64 n)
{
	return c->geom ? 0 : n * c->g.units_per_cluster * c->g.dsize;
}

static int runs_insert(struct ra_runs *m, u32 at, const struct ra_run *e)
{
	if (m->n == m->cap) {
		u32 cap = m->cap ? 2 * m->cap : 16;
		struct ra_run *n = refs_alloc((size_t)cap * sizeof(*n));

		if (!n)
			return -ENOMEM;
		if (m->n)
			memcpy(n, m->r, m->n * sizeof(*n));
		refs_free(m->r);
		m->r = n;
		m->cap = cap;
	}
	memmove(&m->r[at + 1], &m->r[at], (m->n - at) * sizeof(*e));
	m->r[at] = *e;
	m->n++;
	return 0;
}

struct ra_load {
	struct ra_ctx *c;
	struct ra_runs *m;
	int err;
};

/* One compact extent row (F-REC-063 to F-REC-067, F-REC-076) */
static int load_cb(void *ctx, const struct refs_row *row)
{
	struct ra_load *l = ctx;
	struct ra_run e = {};
	const u8 *v = row->val;
	u64 dl;

	if (row->val_len < REFS_WEXT_ROW_LEN ||
	    refs_le16(v + RA_X_LEN) != row->val_len)
		goto bad;
	e.vlcn = refs_le64(v + RA_X_LCN);
	e.flags = refs_le16(v + RA_X_FLAGS);
	e.vcn = refs_le64(v + RA_X_VCN);
	e.n = refs_le32(v + RA_X_COUNT);
	if (!(e.flags & RA_X_COMPACT) || !e.n || e.vcn + e.n < e.vcn ||
	    (e.flags & ~(u16)(RA_X_COMPACT | RA_X_WRITTEN | RA_X_NODATA |
			      RA_X_DIGEST)))
		goto bad;
	dl = e.flags & RA_X_DIGEST ? dig_len(l->c, e.n) : 0;
	if ((e.flags & RA_X_DIGEST) && !dl)
		goto bad;
	/*
	 * a 3.14 row may hold leftover groups after its count's: whole
	 * groups, never used (F-FEAT-025, Q-119)
	 */
	if (REFS_WEXT_ROW_LEN + dl != row->val_len &&
	    (!dl || REFS_WEXT_ROW_LEN + dl > row->val_len ||
	     (row->val_len - REFS_WEXT_ROW_LEN) % dig_len(l->c, 1)))
		goto bad;
	if (l->m->n && l->m->r[l->m->n - 1].vcn + l->m->r[l->m->n - 1].n >
		       e.vcn)
		goto bad;
	if (dl) {
		e.dig = refs_alloc(dl);
		if (!e.dig) {
			l->err = -ENOMEM;
			return REFS_ITER_STOP;
		}
		memcpy(e.dig, v + REFS_WEXT_ROW_LEN, dl);
	}
	l->err = runs_insert(l->m, l->m->n, &e);
	if (l->err) {
		refs_free(e.dig);
		return REFS_ITER_STOP;
	}
	return 0;
bad:
	l->err = -EOPNOTSUPP;
	return REFS_ITER_STOP;
}

/* Split the run around @vcn so that a run starts there */
static int runs_split(struct ra_ctx *c, struct ra_runs *m, u64 vcn)
{
	struct ra_run *a, b;
	u64 dl, k;
	u32 i;

	for (i = 0; i < m->n; i++) {
		a = &m->r[i];
		if (vcn <= a->vcn || vcn >= a->vcn + a->n)
			continue;
		k = vcn - a->vcn;
		b = *a;
		b.vcn = vcn;
		b.n = a->n - (u32)k;
		/* a no-data run's LCN is not an address (F-REC-070) */
		b.vlcn = a->vlcn + k;
		b.dig = NULL;
		if (a->dig) {
			dl = dig_len(c, k);
			b.dig = refs_alloc(dig_len(c, b.n));
			if (!b.dig)
				return -ENOMEM;
			memcpy(b.dig, a->dig + dl, dig_len(c, b.n));
		}
		a->n = (u32)k;
		return runs_insert(m, i + 1, &b);
	}
	return 0;
}

/* Split at both ends of [vcn, vcn + n) */
static int runs_cut(struct ra_ctx *c, struct ra_runs *m, u64 vcn, u64 n)
{
	if (!n || vcn + n < vcn)
		return -ERANGE;
	return runs_split(c, m, vcn) ?: runs_split(c, m, vcn + n);
}

/* Is every cluster of [vcn, vcn + n) in a run without @flag */
static bool runs_cover(const struct ra_runs *m, u64 vcn, u64 n, u16 flag)
{
	u64 at = vcn;
	u32 i;

	for (i = 0; i < m->n && at < vcn + n; i++) {
		const struct ra_run *e = &m->r[i];

		if (e->vcn + e->n <= at)
			continue;
		if (e->vcn > at || (e->flags & flag))
			return false;
		at = e->vcn + e->n;
	}
	return at >= vcn + n;
}

/* Real clusters of a run piece, through the container table */
typedef int (*ra_clu_fn)(struct ra_ctx *c, u64 lcn, u64 n);

static int each_real(struct ra_ctx *c, u64 vlcn, u64 n, ra_clu_fn fn)
{
	u64 lcn, got;
	u32 ci;
	int ret;

	while (n) {
		ret = refs_vlcn_map(c->tx->cmap, vlcn, n, &lcn, &got, &ci);
		if (ret || !got || got > n)
			return ret < 0 ? ret : -ERANGE;
		ret = fn(c, lcn, got);
		if (ret)
			return ret;
		vlcn += got;
		n -= got;
	}
	return 0;
}

/*
 * 0x06's clusters in the data allocator (table 0x21, F-LOG-019 second
 * pass): they were free before and are used after; the run stays held for
 * the transaction (FR-024)
 */
static int mark_used(struct ra_ctx *c, u64 lcn, u64 n)
{
	u64 i;
	int ret;

	for (i = 0; i < n; i++)
		if (!refs_alloc_is_free(c->al, lcn + i)) {
			fail(c, REFS_RWHY_ALLOC, lcn + i);
			return -EEXIST;
		}
	if (!c->al->txn.active) {
		ret = refs_atxn_open(c->al, true);
		if (ret)
			return ret;
	}
	ret = refs_atable_set(c->al, REFS_AT_MEDIUM, lcn, (u32)n, false);
	if (ret)
		fail(c, REFS_RWHY_ALLOC, lcn);
	else
		c->al->held_used += refs_hold_count(&c->al->hold, lcn, n);
	return ret;
}

/*
 * 0x07's clusters back to the allocator: free at the discard checkpoint
 * (F-LOG-019 second pass); held until then, as every freed run of the
 * transaction. Clusters already free stay free (a range already gone
 * succeeds, F-LOG-019: none stays used)
 */
static int mark_free(struct ra_ctx *c, u64 lcn, u64 n)
{
	u64 i = 0, j;
	bool held;
	int ret;

	while (i < n) {
		if (refs_alloc_is_free(c->al, lcn + i)) {
			i++;
			continue;
		}
		held = refs_hold_overlaps(&c->al->hold, lcn + i, 1, NULL);
		for (j = i + 1; j < n && !refs_alloc_is_free(c->al, lcn + j) &&
		     held == refs_hold_overlaps(&c->al->hold, lcn + j, 1, NULL);
		     j++)
			;
		if (held) {
			/* held already (FR-024): only the bits */
			if (!c->al->txn.active) {
				ret = refs_atxn_open(c->al, true);
				if (ret)
					return ret;
			}
			ret = refs_atable_clear(c->al, REFS_AT_MEDIUM, lcn + i,
						(u32)(j - i), false);
			if (!ret)
				c->al->held_used -= j - i;
		} else {
			ret = refs_alloc_free_at(c->al, REFS_WA_DATA, lcn + i,
						 (u32)(j - i));
		}
		if (ret) {
			fail(c, REFS_RWHY_ALLOC, lcn + i);
			return ret;
		}
		i = j;
	}
	return 0;
}

/*
 * Remove [vcn, vcn + n) from @m, freeing the clusters it mapped; with @cow
 * only the parts that still map @cow_vlcn, freeing nothing. @nodata, when
 * given, is set when a removed part mapped no data.
 */
static int runs_remove(struct ra_ctx *c, struct ra_runs *m, u64 vcn, u64 n,
		       bool cow, u64 cow_vlcn, bool *nodata)
{
	u32 i = 0;
	int ret = runs_cut(c, m, vcn, n);

	while (!ret && i < m->n) {
		struct ra_run *e = &m->r[i];

		if (e->vcn < vcn || e->vcn >= vcn + n) {
			i++;
			continue;
		}
		/* copy on write: only the parts that still map the old run */
		if (cow && e->vlcn != cow_vlcn + (e->vcn - vcn)) {
			i++;
			continue;
		}
		if (nodata && (e->flags & RA_X_NODATA))
			*nodata = true;
		if (!cow && !(e->flags & RA_X_NODATA))
			ret = each_real(c, e->vlcn, e->n, mark_free);
		refs_free(e->dig);
		memmove(e, e + 1, (m->n - i - 1) * sizeof(*e));
		m->n--;
	}
	return ret;
}

/* The index of the first run at or after @vcn */
static u32 runs_at(const struct ra_runs *m, u64 vcn)
{
	u32 i;

	for (i = 0; i < m->n && m->r[i].vcn < vcn; i++)
		;
	return i;
}

/* Does a run of @m map a cluster of [vcn, vcn + n) */
static bool runs_any(const struct ra_runs *m, u64 vcn, u64 n)
{
	u32 i;

	for (i = 0; i < m->n; i++)
		if (m->r[i].vcn < vcn + n && m->r[i].vcn + m->r[i].n > vcn)
			return true;
	return false;
}

struct ra_xop {
	const struct refs_mlog_rec *r;
	bool mark;	/* 0x06: the allocator clock is not older */
	const struct ra_runs *clone;	/* 0x0A: the runs to map */
	u64 tvcn;	/* 0x0A: the target range */
	u64 tn;
};

static int extent_edit(struct ra_ctx *c, struct ra_runs *m,
		       const struct ra_xop *xo)
{
	const struct refs_mlog_rec *r = xo->r;
	const u8 *v0, *v;
	u32 l0, len, i;
	u64 vcn, n, pos;
	int ret;

	if (refs_mlog_value(r, 0, &v0, &l0))
		return -EINVAL;
	switch (r->op) {
	case 0x06: {
		/*
		 * the run maps [position, + count) as a row of its own, never
		 * merged, row flags 0x40 OR value 1, its LCN value 0's start as
		 * logged (F-LOG-012, F-LOG-019 fourth pass); a run of a range
		 * that maps no data (0x20) is replaced, one with data refuses
		 */
		u32 f = refs_rplan_run_flags(r);
		struct ra_run e = { .vlcn = refs_le64(v0),
				    .n = refs_le32(v0 + 8),
				    .flags = RA_X_COMPACT };

		if (f == U32_MAX || refs_mlog_value(r, 2, &v, &len) || len != 8)
			return -EINVAL;
		e.flags |= f & RA_X_NODATA;
		e.vcn = refs_le64(v);
		ret = runs_cut(c, m, e.vcn, e.n);
		i = 0;
		while (!ret && i < m->n) {
			struct ra_run *x = &m->r[i];

			if (x->vcn < e.vcn || x->vcn >= e.vcn + e.n ||
			    !(x->flags & RA_X_NODATA)) {
				i++;
				continue;
			}
			refs_free(x->dig);
			memmove(x, x + 1, (m->n - i - 1) * sizeof(*x));
			m->n--;
		}
		if (!ret && runs_any(m, e.vcn, e.n))
			ret = -EOPNOTSUPP;
		if (!ret)
			ret = runs_insert(m, runs_at(m, e.vcn), &e);
		/* a run without 0x20 is an allocation (clock rule) */
		if (!ret && xo->mark && !(e.flags & RA_X_NODATA))
			ret = each_real(c, e.vlcn, e.n, mark_used);
		return ret;
	}
	case 0x07:
		if (r->nval > 2) {
			bool nodata = false;

			/* copy on write: value 0 the old physical run */
			if (refs_mlog_value(r, 2, &v, &len) || len != 8)
				return -EINVAL;
			pos = refs_le64(v);
			n = refs_le64(v0 + 8);
			ret = runs_remove(c, m, pos, n, true, refs_le64(v0),
					  &nodata);
			/* the start of a run without data is no address */
			if (!ret && !nodata)
				ret = each_real(c, refs_le64(v0), n, mark_free);
			return ret;
		}
		return runs_remove(c, m, refs_le64(v0), refs_le64(v0 + 8),
				   false, 0, NULL);
	case 0x0A:
		/*
		 * block clone: the target range's previous clusters are freed
		 * and the range maps the source's (F-LOG-012, F-LOG-019 fourth
		 * pass)
		 */
		ret = runs_remove(c, m, xo->tvcn, xo->tn, false, 0, NULL);
		for (i = 0; !ret && i < xo->clone->n; i++) {
			struct ra_run e = xo->clone->r[i];

			e.dig = NULL;
			if (xo->clone->r[i].dig) {
				e.dig = refs_alloc(dig_len(c, e.n));
				if (!e.dig)
					return -ENOMEM;
				memcpy(e.dig, xo->clone->r[i].dig,
				       dig_len(c, e.n));
			}
			ret = runs_insert(m, runs_at(m, e.vcn), &e);
			if (ret)
				refs_free(e.dig);
		}
		return ret;
	case 0x08:
	case 0x09:
		/* extent row flag 0x10 set or cleared (F-LOG-019) */
		vcn = refs_le64(v0);
		n = refs_le64(v0 + 8);
		ret = runs_cut(c, m, vcn, n);
		for (i = 0; !ret && i < m->n; i++) {
			struct ra_run *e = &m->r[i];

			if (e->vcn < vcn || e->vcn >= vcn + n)
				continue;
			if (e->flags & RA_X_NODATA)
				return -EOPNOTSUPP;
			if (r->op == 0x08)
				e->flags |= RA_X_WRITTEN;
			else
				e->flags &= ~RA_X_WRITTEN;
		}
		return ret;
	case 0x0B: {
		/* the logged checksums of the range (F-LOG-019, G-08) */
		const u8 *dg;
		u32 dl;

		vcn = refs_le64(v0);
		n = refs_le32(v0 + 8);
		if (c->geom || refs_mlog_value(r, 3, &dg, &dl) ||
		    dl != dig_len(c, n) ||
		    refs_mlog_value(r, 4, &v, &len) || len != 1 ||
		    v[0] != c->g.csum_type)
			return -EOPNOTSUPP;
		ret = runs_cut(c, m, vcn, n);
		if (!ret && !runs_cover(m, vcn, n, RA_X_NODATA))
			ret = -EOPNOTSUPP;
		for (i = 0; !ret && i < m->n; i++) {
			struct ra_run *e = &m->r[i];
			u64 at;

			if (e->vcn < vcn || e->vcn >= vcn + n)
				continue;
			at = dig_len(c, e->vcn - vcn);
			if (!e->dig) {
				e->dig = refs_alloc(dig_len(c, e->n));
				if (!e->dig)
					return -ENOMEM;
			}
			memcpy(e->dig, dg + at, dig_len(c, e->n));
			/*
			 * a checksummed run has the version's whole flag word
			 * (0xD0 or 0x150, F-FEAT-003, F-REC-081: no other
			 * checksummed form was seen)
			 */
			e->flags = c->g.csum_flag;
		}
		return ret;
	}
	}
	return -EINVAL;
}

static int run_row(const struct ra_ctx *c, const struct ra_run *e, u8 *row,
		   u32 *len)
{
	u64 dl = e->flags & RA_X_DIGEST ? dig_len(c, e->n) : 0;

	if (REFS_WEXT_ROW_LEN + dl > U16_MAX)
		return -E2BIG;
	memset(row, 0, REFS_WEXT_ROW_LEN);
	refs_put_le64(row + RA_X_LCN, e->vlcn);
	refs_put_le16(row + RA_X_FLAGS, e->flags);
	refs_put_le16(row + RA_X_LEN, REFS_WEXT_ROW_LEN + (u16)dl);
	refs_put_le64(row + RA_X_VCN, e->vcn);
	refs_put_le32(row + RA_X_COUNT, e->n);
	if (dl)
		memcpy(row + REFS_WEXT_ROW_LEN, e->dig, dl);
	*len = REFS_WEXT_ROW_LEN + (u32)dl;
	return 0;
}

static bool run_same(const struct ra_ctx *c, const struct ra_run *a,
		     const struct ra_run *b)
{
	return a->vcn == b->vcn && a->n == b->n && a->vlcn == b->vlcn &&
	       a->flags == b->flags &&
	       (!a->dig || !memcmp(a->dig, b->dig, dig_len(c, a->n)));
}

static bool runs_has(const struct ra_ctx *c, const struct ra_runs *m,
		     const struct ra_run *e)
{
	u32 i;

	for (i = 0; i < m->n; i++)
		if (run_same(c, &m->r[i], e))
			return true;
	return false;
}

/* The changed rows: deletes first, then inserts (as refs_wext_store()) */
static int runs_store(struct ra_ctx *c, struct refs_wtree *wt,
		      const struct ra_runs *old, const struct ra_runs *m)
{
	u8 *row = refs_alloc(U16_MAX);
	u32 i, len;
	int ret = 0;

	if (!row)
		return -ENOMEM;
	for (i = 0; !ret && i < old->n; i++)
		if (!runs_has(c, m, &old->r[i])) {
			ret = run_row(c, &old->r[i], row, &len);
			if (!ret)
				ret = refs_wtree_delete(wt, row + RA_X_VCN,
							REFS_WEXT_KEY_LEN);
		}
	for (i = 0; !ret && i < m->n; i++)
		if (!runs_has(c, old, &m->r[i])) {
			ret = run_row(c, &m->r[i], row, &len);
			if (!ret)
				ret = refs_wtree_insert(wt, row + RA_X_VCN,
							REFS_WEXT_KEY_LEN, row,
							len, m->r[i].flags);
		}
	refs_free(row);
	return ret;
}

static int runs_dup(const struct ra_ctx *c, const struct ra_runs *src,
		    struct ra_runs *dst)
{
	u32 i;
	int ret;

	memset(dst, 0, sizeof(*dst));
	for (i = 0; i < src->n; i++) {
		struct ra_run e = src->r[i];

		if (e.dig) {
			e.dig = refs_alloc(dig_len(c, e.n));
			if (!e.dig)
				return -ENOMEM;
			memcpy(e.dig, src->r[i].dig, dig_len(c, e.n));
		}
		ret = runs_insert(dst, dst->n, &e);
		if (ret) {
			refs_free(e.dig);
			return ret;
		}
	}
	return 0;
}

static int extent_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	struct ra_runs old = {}, m = {};
	struct ra_load l = { .c = c, .m = &old };
	struct refs_tree t = *wt->t;
	struct ra_walk w = { .c = c, .t = &t, .fn = load_cb, .ctx = &l };
	int ret;

	if (wt->emb) {
		t.emb = wt->emb;
		t.emb_len = wt->emb_len;
	}
	ret = tx_walk(&w);
	if (!ret)
		ret = l.err;
	if (!ret)
		ret = runs_dup(c, &old, &m);
	if (!ret)
		ret = extent_edit(c, &m, arg);
	if (!ret)
		ret = runs_store(c, wt, &old, &m);
	runs_free(&old);
	runs_free(&m);
	return ret;
}

static int rec_extent(struct ra_ctx *c, struct ra_tgt *tg)
{
	const struct ra_elt *last = &tg->pa->e[tg->d - 1];
	struct ra_xop xo = { .r = c->r };
	struct ra_row cur = {};
	int ret;

	if (tg->d < 2 || !stream_schema(last->schema))
		return -EOPNOTSUPP;
	/* "not older" includes equal (F-WR-062 step 4) */
	xo.mark = c->r->op == 0x06 && c->r->aclock >= c->p->aclock;
	ret = emb_edit(c, tg->o.id, last->schema, &tg->lv[tg->d - 1],
		       extent_fn, &xo, &cur);
	if (!ret)
		ret = store_up(c, tg, tg->d - 1, &cur);
	row_free(&cur);
	return ret;
}

/* ---- 0x0A, block clone ------------------------------------------------ */

/*
 * Root 6: each cluster of [vlcn, vlcn + n) gets one more reference
 * (F-LOG-019 fourth pass). Its row: key (start, 0x400) for each 0x400
 * clusters, value the key, u32 +0x10 (bit 0 set), u32 +0x14 1, u32 +0x18
 * the sum of the entries, a u16 per cluster from +0x1C with the count in
 * bits 0 to 12 (F-WR-046, F-WR-081); the count rises, the flags stay. A
 * missing row refuses (its trailing bytes are H), as does a full count.
 */
/*
 * Root 6 must be one page in table 0x20's range, or a page this
 * transaction wrote: tables 0x05 and 0x0F take their pages from that range
 * and free them there, like tables 0x20 and 0x21 (F-WR-017, G-27 answered);
 * the transaction's new page comes from it too (refs_wtx_kind()). A page
 * elsewhere (only an older format of ours put it in a metadata container)
 * is refused rather than moved
 */
static int rc_place(struct ra_ctx *c, const struct refs_wtx_tbl *tbl)
{
	const struct refs_pageref *root = refs_wtx_root(c->tx, RA_RC_ROOT);
	const struct refs_wnode *n = refs_wtx_peek(c->tx, tbl->table_id, root);
	struct refs_tree t = { .pc = c->tx->pc, .cmap = c->tx->cmap,
			       .root = root, .table_id = tbl->table_id,
			       .cmp = tbl->cmp };
	struct refs_page *pg = NULL;
	u64 lcn, got;
	u32 ci, k;
	int ret;

	if (n)
		return n->level ? -EOPNOTSUPP : 0;
	ret = refs_tree_root(&t, &pg);
	if (!ret && pg->level)
		ret = -EOPNOTSUPP;
	refs_page_put(pg);
	if (!ret)
		ret = refs_vlcn_map(c->tx->cmap, root->lcn[0], 1, &lcn, &got, &ci);
	if (ret)
		return ret;
	k = refs_acont_lower(c->al, lcn);
	if (k >= c->al->ncont || c->al->cont[k].start > lcn ||
	    refs_alloc_class(c->al, &c->al->cont[k]) != REFS_ACLS_OWN20)
		return fail(c, REFS_RWHY_RC_PAGE, lcn);
	return 0;
}

static int rc_add(struct ra_ctx *c, u64 vlcn, u64 n)
{
	struct refs_wtx_tbl tbl;
	struct refs_wtree_tx ctx;
	struct refs_wtree *wt = NULL;
	struct refs_tree t;
	struct ra_row row = {};
	u8 key[RA_RC_KEY];
	u64 start, k, piece;
	u32 sum;
	int ret = 0;

	while (!ret && n) {
		start = vlcn - vlcn % RA_RC_RANGE;
		piece = start + RA_RC_RANGE - vlcn;
		if (piece > n)
			piece = n;
		refs_put_le64(key, start);
		refs_put_le64(key + 8, RA_RC_RANGE);
		ret = refs_wtx_global_tbl(RA_RC_ROOT, &tbl);
		if (ret)
			break;
		tbl.cmp = refs_cmp_u64_pair;
		ret = rc_place(c, &tbl);
		if (!ret)
			ret = find_paged(c->tx, &tbl,
					 refs_wtx_root(c->tx, RA_RC_ROOT), key,
					 sizeof(key), &row);
		if (!ret && (!row.found || row.vlen != RA_RC_VAL ||
			     memcmp(row.val, key, sizeof(key)) ||
			     !(refs_le32(row.val + RA_RC_HDR) & 1) ||
			     refs_le32(row.val + RA_RC_ONE) != 1))
			ret = -EOPNOTSUPP;
		sum = ret ? 0 : refs_le32(row.val + RA_RC_SUM);
		for (k = vlcn - start; !ret && k < vlcn - start + piece; k++) {
			u8 *e = row.val + RA_RC_ENTRY + 2 * k;

			if ((refs_le16(e) & RA_RC_COUNT) == RA_RC_COUNT ||
			    sum == U32_MAX) {
				ret = -EOPNOTSUPP;
				break;
			}
			refs_put_le16(e, refs_le16(e) + 1);
			sum++;
		}
		if (!ret) {
			refs_put_le32(row.val + RA_RC_SUM, sum);
			wt = refs_zalloc(sizeof(*wt));
			ret = wt ? refs_wobj_tree_open(c->tx, &tbl, c->tx->cmap,
						       refs_wtx_root(c->tx,
								     RA_RC_ROOT),
						       c->pol, &t, wt, &ctx,
						       NULL) : -ENOMEM;
			if (!ret) {
				ret = refs_wtree_update(wt, key, sizeof(key),
							row.val, row.vlen,
							row.flags);
				if (!ret)
					ret = refs_wtree_store_root(wt,
								    RA_RC_ROOT);
				refs_wtree_close(wt);
			}
			refs_free(wt);
			wt = NULL;
		}
		row_free(&row);
		vlcn += piece;
		n -= piece;
	}
	return ret;
}

/* The runs of the stream table held in @tg's last level */
static int runs_load(struct ra_ctx *c, struct ra_tgt *tg, struct ra_runs *m)
{
	const struct ra_elt *last = &tg->pa->e[tg->d - 1];
	struct ra_load l = { .c = c, .m = m };
	struct refs_tree t;
	struct ra_walk w = { .c = c, .t = &t, .fn = load_cb, .ctx = &l };
	int ret;

	if (tg->d < 2 || !stream_schema(last->schema))
		return -EOPNOTSUPP;
	emb_tree(&t, c->tx, tg->o.id, last->schema, c->upcase,
		 tg->lv[tg->d - 1].val, tg->lv[tg->d - 1].vlen);
	ret = emb_check_ml(&t, last->schema, false);
	if (!ret)
		ret = tx_walk(&w);
	return ret ? ret : l.err;
}

/*
 * 0x0A: value 0 the source stream's path (0x05's embedded form), values 1
 * to 3 the source start VCN, the target start VCN and the cluster count,
 * u64 in clusters (F-LOG-019 fifth pass, D; every lab record has 0, 0 and
 * the file's length); a nonzero value 4 was refused by the analysis.
 * The target range maps the source's runs, with their flags and checksums
 * (written rows, F-WR-046); its previous clusters are freed; root 6 counts
 * every source cluster once more when the record's allocator clock is not
 * older than the checkpoint's (equal included, as 0x06)
 */
static int rec_clone(struct ra_ctx *c, const struct ra_path *pa)
{
	const struct refs_mlog_rec *r = c->r;
	struct ra_runs src = {}, cl = {};
	struct ra_xop xo = { .r = r, .clone = &cl };
	struct ra_row cur = {};
	struct ra_path *sp;
	struct ra_tgt *tg;
	const u8 *v0, *v;
	u32 l0, len, i;
	u64 s, n;
	int ret;

	if (refs_mlog_value(r, 0, &v0, &l0) || refs_mlog_value(r, 1, &v, &len) ||
	    len != 8)
		return -EINVAL;
	s = refs_le64(v);
	if (refs_mlog_value(r, 2, &v, &len) || len != 8)
		return -EINVAL;
	xo.tvcn = refs_le64(v);
	if (refs_mlog_value(r, 3, &v, &len) || len != 8)
		return -EINVAL;
	n = refs_le64(v);
	if (!n || n > U32_MAX || s + n < s || xo.tvcn + n < xo.tvcn)
		return -EINVAL;
	xo.tn = n;
	sp = refs_zalloc(sizeof(*sp));
	tg = refs_zalloc(sizeof(*tg));
	if (!sp || !tg) {
		ret = -ENOMEM;
		goto out;
	}
	/* the source's runs of [s, s + n), all with written data */
	ret = path_embedded(v0, l0, sp);
	if (!ret)
		ret = resolve(c, sp, false, tg);
	if (!ret)
		ret = runs_load(c, tg, &src);
	tgt_close(tg);
	if (!ret)
		ret = runs_cut(c, &src, s, n);
	if (!ret && !runs_cover(&src, s, n, RA_X_NODATA))
		ret = -EOPNOTSUPP;
	for (i = 0; !ret && i < src.n; i++) {
		struct ra_run e = src.r[i];

		if (e.vcn < s || e.vcn >= s + n)
			continue;
		e.vcn = e.vcn - s + xo.tvcn;
		e.dig = NULL;
		if (src.r[i].dig) {
			e.dig = refs_alloc(dig_len(c, e.n));
			if (!e.dig) {
				ret = -ENOMEM;
				break;
			}
			memcpy(e.dig, src.r[i].dig, dig_len(c, e.n));
		}
		ret = runs_insert(&cl, cl.n, &e);
		if (ret)
			refs_free(e.dig);
	}
	/* the target */
	if (!ret)
		ret = resolve(c, pa, false, tg);
	if (!ret && (tg->d < 2 || !stream_schema(pa->e[tg->d - 1].schema)))
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = emb_edit(c, tg->o.id, pa->e[tg->d - 1].schema,
			       &tg->lv[tg->d - 1], extent_fn, &xo, &cur);
	if (!ret)
		ret = store_up(c, tg, tg->d - 1, &cur);
	tgt_close(tg);
	if (!ret && r->aclock >= c->p->aclock)
		for (i = 0; !ret && i < cl.n; i++)
			ret = rc_add(c, cl.r[i].vlcn, cl.r[i].n);
out:
	row_free(&cur);
	runs_free(&src);
	runs_free(&cl);
	if (sp)
		path_free(sp);
	refs_free(sp);
	refs_free(tg);
	return ret;
}

/* ---- 0x05, 0x0E, 0x0F, 0x10 ------------------------------------------- */

/*
 * 0x05: the row of the path's last element moves under the new parent
 * path (value 0) with the new key (value 1); value and flags stay
 * (F-LOG-019: 165 records, six pairs)
 */
static int rec_move(struct ra_ctx *c, const struct ra_path *pa)
{
	struct ra_path *np = NULL, *pp = NULL;
	struct ra_tgt *tg;
	struct ra_row row = {}, nr = {};
	const u8 *v0, *v1;
	u32 l0, l1, i;
	int ret;

	if (pa->n < 2 || refs_mlog_value(c->r, 0, &v0, &l0) ||
	    refs_mlog_value(c->r, 1, &v1, &l1))
		return -EINVAL;
	tg = refs_zalloc(sizeof(*tg));
	np = refs_zalloc(sizeof(*np));
	pp = refs_zalloc(sizeof(*pp));
	if (!tg || !np || !pp) {
		ret = -ENOMEM;
		goto out;
	}
	/* the old row, then its delete in the old parent */
	ret = resolve(c, pa, false, tg);
	if (!ret)
		ret = row_copy(&row, tg->lv[pa->n - 1].key,
			       tg->lv[pa->n - 1].klen, tg->lv[pa->n - 1].val,
			       tg->lv[pa->n - 1].vlen,
			       tg->lv[pa->n - 1].flags);
	if (!ret)
		ret = row_at(c, tg, pa->n - 2, del_fn, &row);
	tgt_close(tg);
	if (ret)
		goto out;
	ret = path_embedded(v0, l0, np);
	if (ret)
		goto out;
	/* the new row: the new key (its prefix as the old one had it) */
	{
		u32 pre = rec_schema(np->e[np->n - 1].schema) ? RA_PREFIX : 0;

		if (pre && row.klen < RA_PREFIX) {
			ret = -EINVAL;
			goto out;
		}
		nr.key = refs_zalloc(l1 + pre);
		if (!nr.key) {
			ret = -ENOMEM;
			goto out;
		}
		memcpy(nr.key, row.key, pre);
		memcpy(nr.key + pre, v1, l1);
		nr.klen = l1 + pre;
		nr.val = row.val;
		nr.vlen = row.vlen;
		nr.flags = row.flags;
	}
	ret = resolve(c, np, false, tg);
	if (!ret)
		ret = row_at(c, tg, np->n - 1, ins_fn, &nr);
	tgt_close(tg);
	nr.val = NULL;
out:
	row_free(&row);
	row_free(&nr);
	if (np) {
		path_free(np);
		refs_free(np);
	}
	if (pp)
		path_free(pp);
	refs_free(pp);
	refs_free(tg);
	(void)i;
	return ret;
}

/* 0x10: the payload of the object-table row (F-OBJ-011, F-LOG-019) */
static int rec_payload(struct ra_ctx *c, u64 id)
{
	const struct refs_wobj_policy *wp;
	struct refs_wobj_tx *o;
	u8 *val = refs_alloc(RA_OBJ_VAL_MAX), *nv = refs_alloc(RA_OBJ_VAL_MAX);
	const u8 *v0;
	u32 l0, len, nlen;
	u16 flags;
	bool has;
	int ret;

	o = refs_zalloc(sizeof(*o));
	if (!val || !nv || !o) {
		ret = -ENOMEM;
		goto out;
	}
	ret = refs_mlog_value(c->r, 0, &v0, &l0) || l0 != 8 ? -EINVAL : 0;
	if (!ret)
		ret = refs_wobj_policy_get(refs_wver_key(c->tx->pc->v), &wp);
	if (!ret)
		ret = refs_wobj_get(c->tx, id, val, RA_OBJ_VAL_MAX, &len,
				    &flags);
	if (!ret)
		ret = refs_wobj_fields(val, len, NULL, &has, NULL);
	if (!ret && !has)
		ret = -EOPNOTSUPP;	/* a row without a payload: not seen */
	if (!ret)
		ret = refs_wobj_gain_payload(wp, val, len, refs_le64(v0), nv,
					     RA_OBJ_VAL_MAX, &nlen);
	if (!ret)
		ret = refs_wobj_open(o, c->tx);
	if (!ret) {
		ret = refs_wobj_apply(o, REFS_WOBJ_UPDATE, id, nv, nlen, flags);
		if (!ret)
			ret = refs_wobj_close(o);
		else
			refs_wobj_cancel(o);
	}
	if (!ret)
		ret = chg_add(c, id);
out:
	refs_free(o);
	refs_free(val);
	refs_free(nv);
	return ret;
}

/*
 * 0x0F: delete the table. An embedded table goes with its row, which the
 * 0x02 that follows removes (F-LOG-019: Windows' delete is a 0x0F of each
 * level, then the 0x02 of the row): nothing changes here for a leaf root.
 * A one-element path deletes the object: its row in both object tables
 * and its tree's root page (a one-page table only)
 */
static int rec_drop(struct ra_ctx *c, struct ra_tgt *tg)
{
	struct refs_pageref root;
	const u8 *v;
	u32 len;
	int ret;

	if (tg->d > 1)
		return c->r->nval ? -EOPNOTSUPP : 0;	/* a leaf (resolve()) */
	/*
	 * a one-page table only; the root as the transaction has it (an
	 * earlier record of the replay may have written it)
	 */
	if (tg->o.wt.pages_below)
		return -EOPNOTSUPP;
	root = tg->o.root;
	refs_wtree_close(&tg->o.wt);
	tg->open = false;
	ret = refs_wtx_drop(c->tx, tg->o.id, &root);
	if (!ret) {
		refs_wobj_unfix(c->tx, tg->o.id);
		ret = refs_wobj_remove(c->tx, tg->o.id);
	}
	/*
	 * with value 0, the parent's ID: the (parent, child) row of root 4
	 * goes too (F-LOG-019 third pass: no row is left for a directory
	 * deleted in the window, and this is the record of its delete that
	 * names the parent)
	 */
	if (!ret && c->r->nval) {
		if (refs_mlog_value(c->r, 0, &v, &len) || len != 16)
			return -EINVAL;
		ret = refs_pc_remove(c->tx, refs_le64(v + 8), tg->o.id);
	}
	if (!ret)
		chg_drop(c, tg->o.id);
	return ret;
}

/* ---- the records ------------------------------------------------------ */

static int apply_rec(struct ra_ctx *c, const struct ra_path *pa)
{
	const struct refs_mlog_rec *r = c->r;
	struct ra_tgt *tg;
	const u8 *v;
	u32 len;
	int ret;

	if (r->op == 0x12)
		return 0;	/* no change: the skip rule's input (F-LOG-019) */
	if (r->op == 0x05)
		return rec_move(c, pa);
	if (r->op == 0x0A)
		return rec_clone(c, pa);
	tg = refs_zalloc(sizeof(*tg));
	if (!tg)
		return -ENOMEM;
	ret = resolve(c, pa, r->op == 0x00, tg);
	if (ret)
		goto out;
	switch (r->op) {
	case 0x00:
		break;
	case 0x01:
	case 0x02:
	case 0x03:
		ret = rec_rows(c, tg);
		break;
	case 0x04:
	case 0x0D:
	case 0x1F:
	case 0x20:
		ret = rec_root(c, tg);
		break;
	case 0x06:
	case 0x07:
	case 0x08:
	case 0x09:
	case 0x0B:
		ret = rec_extent(c, tg);
		break;
	case 0x0E:
		/* the (parent, child) row of root 4 (F-LOG-019 third pass) */
		if (tg->d != 1 || refs_mlog_value(r, 0, &v, &len) || len != 16) {
			ret = -EOPNOTSUPP;
			break;
		}
		ret = refs_pc_add(c->tx, refs_le64(v + 8), tg->o.id);
		break;
	case 0x0F:
		ret = rec_drop(c, tg);
		break;
	case 0x10:
		ret = tg->d == 1 ? rec_payload(c, tg->o.id) : -EOPNOTSUPP;
		break;
	default:
		ret = -EOPNOTSUPP;
	}
out:
	tgt_close(tg);
	refs_free(tg);
	return ret;
}

static int record(struct ra_ctx *c, const struct refs_mlog_rec *r)
{
	struct ra_path *pa;
	int ret;

	c->r = r;
	if (r->npath) {
		pa = refs_zalloc(sizeof(*pa));
		if (!pa)
			return fail(c, REFS_RWHY_NOMEM, 0);
		ret = path_copy(r, pa);
		if (ret) {
			refs_free(pa);
			return fail(c, ret == -ENOMEM ? REFS_RWHY_NOMEM :
				    REFS_RWHY_MALFORMED, r->lsn);
		}
		/* the target of the next record without a path (F-LOG-005) */
		path_free(&c->cur);
		c->cur = *pa;
		c->have_cur = true;
		refs_free(pa);
	} else if (!c->have_cur) {
		return fail(c, REFS_RWHY_NO_PATH, r->lsn);
	}
	ret = apply_rec(c, &c->cur);
	if (!ret)
		return 0;
	if (ret == -ENOMEM)
		return fail(c, REFS_RWHY_NOMEM, 0);
	if (ret == -EFBIG)
		return fail(c, REFS_RWHY_SIZE, r->lsn);
	/*
	 * 3.1 to 3.3: the pages do not fit container 0
	 * (refs_alloc_open(): F-WR-130 follow-up, container table +0x50 area
	 * open)
	 */
	if (ret == -ENOSPC && c->al && c->al->why == REFS_AQ_META_CONT0)
		return fail(c, REFS_RWHY_META_CONT0, r->lsn);
	/* a page of the full runs of tables 0x20/0x22 on 3.1 to 3.3 (W-7) */
	if (ret == -EOPNOTSUPP && c->al &&
	    (c->al->why == REFS_AQ_NEXT_META ||
	     c->al->why == REFS_AQ_RUNS_FULL))
		return fail(c, REFS_RWHY_ALLOC, r->lsn);
	if (ret == -EOPNOTSUPP || ret == -EMEDIUMTYPE)
		return fail(c, REFS_RWHY_TABLE, r->lsn);
	return fail(c, REFS_RWHY_APPLY, r->lsn);
}

static int rec_cb(void *ctx, const struct refs_mlog_rec *r)
{
	struct ra_ctx *c = ctx;
	struct refs_rplan *p = c->p;
	u32 idx = c->idx++;
	const struct refs_rtx *t;

	/*
	 * one record at a time: a window holds up to tens of thousands of
	 * them, all in one transaction (a read-write mount replays it in
	 * the mount, under the superblock's mutex)
	 */
	refs_cond_resched();
	while (c->ti < p->ntx && p->tx[c->ti].last < idx)
		c->ti++;
	/* the previous record's path counts whatever its fate (F-LOG-005) */
	if (c->ti >= p->ntx || idx < p->tx[c->ti].first ||
	    p->tx[c->ti].fate != REFS_RTX_APPLY) {
		if (r->npath) {
			struct ra_path *pa = refs_zalloc(sizeof(*pa));

			if (!pa)
				return fail(c, REFS_RWHY_NOMEM, 0);
			if (!path_copy(r, pa)) {
				path_free(&c->cur);
				c->cur = *pa;
				c->have_cur = true;
			}
			refs_free(pa);
		}
		return 0;
	}
	t = &p->tx[c->ti];
	c->t = t;
	return record(c, r);
}

/*
 * A run the replay holds: its allocated clusters are not free space, so
 * the allocator's budget must not take them off the free count
 * (refs_alloc @held_used; a 0x07 of the window frees most of them, a
 * delete of large files holds more than the volume has free)
 */
static int hold_run(struct refs_alloc *al, u64 lcn, u64 n)
{
	int ret = refs_hold_insert(&al->hold, lcn, n, 0);
	u64 i;

	for (i = 0; !ret && i < n; i++)
		if (!refs_alloc_is_free(al, lcn + i))
			al->held_used++;
	return ret;
}

/* The FR-024 holds: never a page on a run 0x06 or 0x07 names */
static int push_holds(struct refs_alloc *al, const struct refs_rplan *p)
{
	u32 i, j;
	int ret;

	for (i = 0; i < p->nhold; i++) {
		u64 at = p->hold[i].lcn, end = at + p->hold[i].n;

		/* around the runs already held (seeded from the older one) */
		for (j = 0; j < al->hold.n && at < end; j++) {
			const struct refs_hold_run *h = &al->hold.runs[j];

			if (h->start + h->len <= at)
				continue;
			if (h->start >= end)
				break;
			if (h->start > at) {
				ret = hold_run(al, at, h->start - at);
				if (ret)
					return ret;
				j++;
			}
			at = h->start + h->len;
		}
		if (at < end) {
			ret = hold_run(al, at, end - at);
			if (ret)
				return ret;
		}
	}
	return 0;
}

static int walk(struct ra_ctx *c, struct refs_volume *vol)
{
	struct refs_rplan *p = c->p;
	u8 *buf = refs_alloc(REFS_MLOG_BLOCK);
	u32 i;
	int ret = 0;

	if (!buf)
		return fail(c, REFS_RWHY_NOMEM, 0);
	for (i = 0; i < p->win.n && !ret; i++) {
		ret = refs_mlog_read(vol, &p->log, p->win.lsn[i], buf);
		if (ret) {
			ret = fail(c, REFS_RWHY_IO, p->win.lsn[i]);
			break;
		}
		ret = refs_mlog_records(buf, REFS_MLOG_BLOCK, p->win.lsn[i],
					p->log.poff, REFS_MLOG_STRICT, rec_cb,
					c);
		if (ret && ret != -EROFS)
			ret = fail(c, REFS_RWHY_MALFORMED, p->win.lsn[i]);
	}
	refs_free(buf);
	return ret;
}

/*
 * After the window: +0x18 of every object the replay changed is the
 * window's end, the LSN after its last entry (F-LOG-019, G-13); on 3.7 and
 * 3.14 +0x88 of both object table roots is raised to the highest object
 * the replay created (F-WR-039: the last ID given)
 */
static int finish(struct ra_ctx *c)
{
	const struct refs_wobj_policy *wp;
	struct refs_wobjroot wr;
	struct refs_wobj_tx *o;
	u8 *val = refs_alloc(RA_OBJ_VAL_MAX);
	bool last = false;
	u32 i, len;
	u16 flags;
	int ret;

	o = refs_zalloc(sizeof(*o));
	if (!val || !o) {
		refs_free(val);
		refs_free(o);
		return -ENOMEM;
	}
	ret = refs_wobj_policy_get(refs_wver_key(c->tx->pc->v), &wp);
	if (!ret && wp->root_fields && c->max_new) {
		ret = refs_wobjroot_get(c->tx, REFS_ROOT_OBJECT, &wr);
		last = !ret && c->max_new > wr.last_id;
	}
	/* +0x88 goes with an edit of the object tables (refs_wobj_close()) */
	if (!ret && last && !c->nchg)
		ret = -EOPNOTSUPP;
	for (i = 0; !ret && i < c->nchg; i++) {
		ret = refs_wobj_get(c->tx, c->chg[i], val, RA_OBJ_VAL_MAX, &len,
				    &flags);
		if (!ret)
			ret = refs_wobj_patch_lsn(val, len, c->p->win.end_lsn);
		if (!ret)
			ret = refs_wobj_open(o, c->tx);
		if (ret)
			break;
		if (last && i == c->nchg - 1)
			ret = refs_wobjroot_set_last_id(o, c->max_new);
		if (!ret)
			ret = refs_wobj_apply(o, REFS_WOBJ_UPDATE, c->chg[i],
					      val, len, flags);
		if (!ret)
			ret = refs_wobj_close(o);
		else
			refs_wobj_cancel(o);
	}
	refs_free(o);
	refs_free(val);
	return ret;
}

/**
 * refs_rapply_run() - apply a plan into the overlay (FR-025 to FR-030)
 * @vol: the volume opened on the overlay device (writable), at the same
 *	newest checkpoint the plan was made on
 * @p: the plan, without a refusal
 * @upcase: the volume's upcase table (directory key order)
 *
 * One write transaction with REFS_WTX_REPLAY: the allocator of the newest
 * checkpoint with the plan's holds (FR-024), the applied records in window
 * order, the roots every checkpoint carries (F-WR-022), and the commit
 * with the discard position as the log position and the base's allocator
 * clock (FR-034); it writes the pages and the discard checkpoint into the
 * overlay, never to the volume. A failing record refuses the whole replay
 * (FR-023): @p->why is set and nothing is committed.
 *
 * Return: 0, -EROFS with @p->why set, or an error.
 */
int refs_rapply_run(struct refs_volume *vol, struct refs_rplan *p,
		    const u16 *upcase)
{
	/* a block clone's reference counts change root 6 (F-WR-046) */
	struct refs_wtx_opts opts = {
		.flags = REFS_WTX_REPLAY, .payload = REFS_WCKPT_PL_NONE,
		.log_pos = p->discard,
		.roots_extra = REFS_WCKPT_ROOT(RA_RC_ROOT),
	};
	const struct refs_ver_rules *vr;
	struct refs_walloc_ops ops;
	struct refs_alloc *al;
	struct ra_ctx *c;
	int ret;

	if (p->why != REFS_RWHY_OK)
		return -EROFS;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	c->p = p;
	c->upcase = upcase;
	/*
	 * records with pages below are edited through the transaction: their
	 * rows read with its load (emb_lookup()), their pages counted
	 * (emb_edit()), the references in the record's root slotted
	 * (rec_slots())
	 */
	c->ml_rec = true;
	c->geom = refs_wext_geom_ck(&vol->vbr, vol->ck.flags, &c->g);
	ret = refs_wpolicy_get(refs_wver_key(&vol->vbr), &c->pol);
	if (ret) {
		refs_free(c);
		return ret;
	}
	al = refs_zalloc(sizeof(*al));
	c->tx = refs_zalloc(sizeof(*c->tx));
	if (!al || !c->tx) {
		refs_free(al);
		refs_free(c->tx);
		refs_free(c);
		return -ENOMEM;
	}
	ret = refs_alloc_open(vol, NULL, al);
	if (ret) {
		refs_free(al);
		al = NULL;
		goto out;
	}
	/*
	 * R1 writes nothing to the volume: the 3.1 to 3.3 rule that keeps
	 * pages in container 0 (refs_alloc_open(), F-WR-130 follow-up)
	 * guards written volumes only, so the view in memory places pages as
	 * F-WR-130's W-7 does
	 */
	if (p->memory && al->meta_cont0) {
		al->next_meta = true;
		al->meta_cont0 = false;
	}
	c->al = al;
	ret = push_holds(al, p);
	if (ret)
		goto out;
	refs_alloc_walloc_ops(&ops);
	ret = refs_wtx_begin(c->tx, &vol->pc, &vol->cmap, &vol->sb, &ops, al,
			     &opts);
	if (ret)
		goto out;
	ret = walk(c, vol);
	if (!ret)
		ret = finish(c);
	if (!ret && (c->tx->changed || c->tx->ndirty)) {
		vr = refs_ver_rules(refs_wver_key(&vol->vbr));
		ret = refs_wtx_touch_required(c->tx, vr ? vr->roots : 0);
	}
	if (!ret)
		ret = refs_wtx_commit(c->tx, true);
	if (ret == -EFBIG)
		fail(c, REFS_RWHY_SIZE, refs_rovl_bytes(vol->dev));
	if (ret && c->why == REFS_RWHY_OK)
		fail(c, REFS_RWHY_APPLY, (u64)-ret);
out:
	path_free(&c->cur);
	refs_free(c->chg);
	if (refs_wtx_state(c->tx) == REFS_WTX_OPEN)
		refs_wtx_abort(c->tx);
	refs_wtx_release(c->tx);
	refs_free(c->tx);
	if (al) {
		refs_alloc_release(al);
		refs_free(al);
	}
	if (c->why != REFS_RWHY_OK) {
		p->why = c->why;
		p->detail = c->detail;
		refs_rplan_text(p);
		ret = -EROFS;
	}
	refs_free(c);
	return ret;
}

/* ---- the change journal after a read-write replay (FR-040) ------------- */

struct ra_jid {
	bool simple;
	u64 id;
	bool done;
};

/* The 0xF0 row of the Change Journal record: its ID at +0x1C */
static int jid_fn(struct ra_ctx *c, struct refs_wtree *wt, void *arg)
{
	struct ra_jid *j = arg;
	struct ra_row row = {};
	struct refs_tree t = *wt->t;
	u8 key[16];
	u64 max, old;
	int ret;

	/* the row's key: the 8-byte prefix, then the 0xF0 key (F-USN-002) */
	memset(key, 0, sizeof(key));
	if (j->simple) {
		key[RA_PREFIX] = 0xF0;
		ret = refs_tree_lookup(&t, key, RA_PREFIX + 6, row_cb, &row,
				       NULL);
	} else {
		key[RA_PREFIX] = 1;
		refs_put_le16(key + RA_PREFIX + 2, 0x8000);
		key[RA_PREFIX + 4] = 0xF0;
		ret = refs_tree_lookup(&t, key, RA_PREFIX + 8, row_cb, &row,
				       NULL);
	}
	if (!ret && !row.found)
		ret = -ENOENT;
	if (!ret)
		ret = row.err;
	if (!ret && refs_wusn_info_row(row.key, row.klen, row.val, row.vlen,
				       j->simple, &max, &old) != 1)
		ret = -EOPNOTSUPP;
	if (!ret) {
		refs_put_le64(row.val + 0x1C, j->id);
		ret = refs_wtree_update(wt, row.key, row.klen, row.val,
					row.vlen, row.flags);
	}
	if (!ret)
		j->done = true;
	row_free(&row);
	return ret;
}

/**
 * refs_rapply_journal() - recreate the change journal after a read-write
 *	replay (FR-040; F-WR-047 (3) "Field by field")
 * @vol: the volume as the replay left it (the discard checkpoint newest)
 * @upcase: its upcase table
 * @clock: the discard checkpoint's clock, the session's own
 * @now: the time as a FILETIME, the new journal ID
 *
 * Windows gives the journal a new ID at the replay mount, after the
 * discard checkpoint: of the 0xF0 value of the Change Journal record only
 * the 8 bytes at +0x1C change; its file, stream and records stay as they
 * are, First and Next USN are 0. One transaction of the session, committed
 * as a checkpoint at the discard position (clock + 1, no payload).
 *
 * Return: 0, -ENOENT without a journal, or an error (nothing committed).
 */
int refs_rapply_journal(struct refs_volume *vol, const u16 *upcase, u64 clock,
			u64 now)
{
	struct refs_wtx_opts opts = {
		.flags = REFS_WTX_SESSION, .payload = REFS_WCKPT_PL_NONE,
		.session_clock = clock,
	};
	static const char cj[] = "Change Journal";
	struct refs_walloc_ops ops;
	struct refs_alloc *al;
	struct ra_ctx *c;
	struct ra_tgt *tg;
	struct ra_path *pa;
	struct ra_row cur = {};
	struct ra_jid j = { .id = now };
	u8 name[2 * (sizeof(cj) - 1)], key[REFS_WDIR_NAME_KEY_MAX];
	u16 kl;
	u32 i;
	int ret;

	for (i = 0; i < sizeof(cj) - 1; i++) {
		name[2 * i] = (u8)cj[i];
		name[2 * i + 1] = 0;
	}
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, sizeof(cj) - 1,
				 key, &kl);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	al = refs_zalloc(sizeof(*al));
	tg = refs_zalloc(sizeof(*tg));
	pa = refs_zalloc(sizeof(*pa));
	if (c)
		c->tx = refs_zalloc(sizeof(*c->tx));
	if (!c || !al || !tg || !pa || !c->tx) {
		ret = -ENOMEM;
		goto free;
	}
	c->upcase = upcase;
	c->ml_rec = true;
	ret = refs_wpolicy_get(refs_wver_key(&vol->vbr), &c->pol);
	if (!ret)
		ret = refs_alloc_open(vol, NULL, al);
	if (ret)
		goto free;
	c->al = al;
	refs_alloc_walloc_ops(&ops);
	ret = refs_wtx_begin(c->tx, &vol->pc, &vol->cmap, &vol->sb, &ops, al,
			     &opts);
	if (ret)
		goto out;
	/* the path: object 0x520, the record's row (its schema from it) */
	{
		u8 okey[REFS_OBJ_KEY_LEN];

		refs_wobj_key(okey, REFS_WFMT_SYSDIR);
		ret = elt_set(&pa->e[0], REFS_SCHEMA_OBJECT,
			      REFS_SCHEMA_DIRECTORY, okey, sizeof(okey)) ?:
		      elt_set(&pa->e[1], REFS_SCHEMA_DIRECTORY, 0, key, kl);
		pa->n = ret ? 0 : 2;
	}
	if (!ret)
		ret = obj_open(c, &pa->e[0], &tg->o);
	if (!ret) {
		tg->open = true;
		tg->pa = pa;
		tg->d = 2;
		ret = find_paged(c->tx, &tg->o.tbl, &tg->o.root, key, kl,
				 &tg->lv[1]);
	}
	if (!ret && (!tg->lv[1].found || tg->lv[1].vlen < 0x10))
		ret = -ENOENT;
	if (!ret) {
		pa->e[1].schema = refs_le32(tg->lv[1].val + 0x0C);
		if (!rec_schema(pa->e[1].schema))
			ret = -EOPNOTSUPP;
	}
	if (!ret) {
		j.simple = refs_attr_simple_keys(pa->e[1].schema);
		ret = emb_edit(c, tg->o.id, pa->e[1].schema, &tg->lv[1], jid_fn,
			       &j, &cur);
	}
	if (!ret)
		ret = store_up(c, tg, 1, &cur);
	if (!ret) {
		const struct refs_ver_rules *vr = refs_ver_rules(refs_wver_key(&vol->vbr));

		ret = refs_wtx_touch_required(c->tx, vr ? vr->roots : 0);
	}
	if (!ret)
		ret = refs_wtx_commit(c->tx, true);
out:
	row_free(&cur);
	tgt_close(tg);
	if (refs_wtx_state(c->tx) == REFS_WTX_OPEN)
		refs_wtx_abort(c->tx);
	refs_wtx_release(c->tx);
	refs_alloc_release(al);
free:
	if (pa)
		path_free(pa);
	refs_free(pa);
	refs_free(tg);
	if (c) {
		refs_free(c->chg);
		refs_free(c->tx);
	}
	refs_free(c);
	refs_free(al);
	return ret;
}
