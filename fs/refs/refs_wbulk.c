// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wbulk.c - a whole table built from sorted rows, and the embedded
 * roots of records (spec 032 part D: T030 to T033, FR-009, FR-010).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed (docs/format/write-side.md F-WR-023, F-WR-050, F-WR-068,
 * F-WR-069, F-WR-095, docs/format/btree.md F-BTREE-016 to F-BTREE-024,
 * F-BTREE-061, F-BTREE-062, F-BTREE-066 to F-BTREE-068):
 *  - V, the separator between two pages (refs_wsep_key(): names are cut as
 *    F-WR-050 says, every other key kind as refs_wsplit.c documents) and
 *    the last row of an inner node (flag 0x2: the empty key in the root
 *    and in the rightmost node, otherwise the key the parent holds for the
 *    node, F-BTREE-061);
 *  - V, exact root counters: pages below the root, leaf rows (F-BTREE-023,
 *    F-BTREE-024), for an embedded root the rows of its own tree;
 *  - V, the table-specific area lengths per schema (F-BTREE-068);
 *  - V, the size of an embedded root: fixed on 3.1 and 3.2 (400 for the
 *    records 0x110 and 0x170, 352 for the stream table 0x120, F-WR-087,
 *    F-WR-127), fixed on 3.4 and 3.7 (640 for the
 *    schemas 0x180, 0x190, 0x1D0, 0x1F0, 800 for 0x1C0 and 0x1E0, 376 for
 *    the stream tables), on 3.14 the used bytes rounded up to 8, at least
 *    248 for a 0x200 stream table (F-WR-095); the key index ends at the
 *    end of the value and the free gap lies in between;
 *  - V, the key index of a stream table root at level 0: 0xFFFF entries on
 *    3.4 and 3.7 (node flags 0x06), delta keys with base 0 on 3.14 (node
 *    flags 0x0E) while every start VCN fits 16 bits (F-WR-118), as the
 *    tree writer writes the same root (refs_wedit.c).
 *
 * Writer choices, not format facts:
 *  - the fill share is the owner's choice of 2026-12-02, 90 % of a page as
 *    the split counts it (the row size plus 4 against the share of the
 *    capacity of an empty page), and an argument; the facts give no fill
 *    for a bulk build and a reader accepts any (F-WR-050);
 *  - a node takes at least two rows when two fit a page, so no node is
 *    left with one row only because the next row is big;
 *  - when the last node would be filled less than a quarter, it and the
 *    node before it share their rows by bytes, so no node is nearly empty;
 *  - a table that fits the root page is one root leaf (the root page holds
 *    less than another page, it carries the index root); a table that does
 *    not fit it is cut into at least two leaves, also when one page would
 *    hold the rows, so the root never is a page that overflows;
 *  - a table without rows is a root leaf with no rows (F-WR-068 gives row
 *    counts only; the plainest valid shape);
 *  - the pages are handed to refs_wtree_ops.put one at a time, leaves
 *    first, the root last; after an error the caller aborts the
 *    transaction (the pages already put are not given back here);
 *  - an embedded root has the rows in the order given (their keys have the
 *    record's own order, not a table's), is a single node, and refuses
 *    -E2BIG what does not fit: an existing one grows into pages below
 *    through the tree writer's edits (refs_wedit.c, 2.1), which write it
 *    with refs_wnode_emit_emb(); the largest one built is
 *    REFS_WBULK_EMB_MAX bytes.
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wbulk.h"
#include "refs_wsplit.h"
#include "refs_wver.h"

/* Area lengths of the index root's table-specific part (F-BTREE-068) */
struct wb_schema {
	u32 schema;
	u16 tsa_len;
	u16 emb_fixed;	/* embedded root of a new record, 3.1 to 3.7; 0: none */
};

static const struct wb_schema wb_schemas[] = {
	{ 0x110, 128, 400 }, { 0x170, 128, 400 }, { 0x120, 96, 352 },
	{ 0x130, 64, 0 },
	{ 0x140, 192, 0 }, { 0x150, 192, 0 }, { 0x160, 192, 0 },
	{ 0x180, 128, 640 }, { 0x190, 128, 640 }, { 0x1C0, 128, 800 },
	{ 0x1D0, 128, 640 }, { 0x1E0, 128, 800 }, { 0x1F0, 128, 640 },
	{ 0x1A0, 96, 376 }, { 0x200, 96, 376 },
	{ 0xE010, 512, 0 }, { 0xE030, 512, 0 }, { 0xE040, 512, 0 },
	{ 0xE060, 200, 0 }, { 0xE080, 512, 0 }, { 0xE090, 72, 0 },
	{ 0xE0B0, 512, 0 }, { 0xE0C0, 512, 0 }, { 0xE0D0, 192, 0 },
	{ 0xE100, 512, 0 }, { 0xE130, 512, 0 }, { 0xE140, 512, 0 },
};

/* 3.14: the least size of a 0x200 data stream table (F-WR-095) */
#define WB_STREAM2_MIN		248
/* The other stream table schema (3.4 and 3.7, F-REC-005) */
#define WB_SCHEMA_STREAM1	0x1A0
#define WB_SCHEMA_STREAM2	0x200
/* Share below which the last node is balanced with the one before it */
#define WB_MIN_SHARE		4	/* a quarter of the capacity */
#define WB_MIN_ROWS		2
/* Index root +0x16 (F-BTREE-065), see struct refs_wbulk */
#define WB_IROOT16_OFF		0x16
/* Index header: free space (F-BTREE-028) */
#define WB_IHDR_FREE_OFF	0x08

static const struct wb_schema *wb_find(u32 schema)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(wb_schemas); i++)
		if (wb_schemas[i].schema == schema)
			return &wb_schemas[i];
	return NULL;
}

/**
 * refs_wbulk_tsa_len() - length of the table-specific area of a schema
 * @schema: schema ID (F-BTREE-020)
 * @len: set to the length (F-BTREE-068: the schema row's +0x34)
 *
 * Return: 0, or -EOPNOTSUPP for a schema that is not in the table.
 */
int refs_wbulk_tsa_len(u32 schema, u32 *len)
{
	const struct wb_schema *s = wb_find(schema);

	if (!s)
		return -EOPNOTSUPP;
	*len = s->tsa_len;
	return 0;
}

/**
 * refs_wbulk_emb_size_v1x() - size of an embedded root on 1.1 and 1.2
 * @schema: schema ID of the embedded table
 *
 * The length is fixed by the schema (F-V1X-046, F-V1X-045 (b)). A function of
 * its own, so that the one for 3.x goes on refusing the keys of 1.x.
 *
 * Return: the size of the value, 0 for a schema that is not embedded on 1.x.
 */
u32 refs_wbulk_emb_size_v1x(u32 schema)
{
	const struct refs_wpage_form_v1x *f = refs_wpage_form_v1x(schema);

	return f ? f->emb_len : 0;
}

/**
 * refs_wbulk_emb_size() - size of the embedded root of a new record
 * @vkey: version key (refs_wver_key())
 * @schema: schema ID of the embedded table
 * @used: bytes it needs: index root, area, index header, rows, key index
 * @size: set to the size of the value
 *
 * 3.1 to 3.7: the fixed size of the schema, whatever the content
 * (F-WR-095; 3.3 F-WR-127; 3.1 and 3.2 F-WR-087, F-WR-127);
 * 3.14: @used rounded up to 8, at least 248 for a 0x200 stream table, at
 * most REFS_WTREE_EMB_314_STREAM_MAX for a stream table (F-WR-118).
 *
 * Return: 0, -EINVAL for a version or a schema without a rule, -E2BIG when
 * @used does not fit the fixed size, a 3.14 stream table's one level, or
 * REFS_WBULK_EMB_MAX.
 */
int refs_wbulk_emb_size(u8 vkey, u32 schema, u32 used, u32 *size)
{
	const struct wb_schema *s = wb_find(schema);
	u32 sz;

	if (!s || !s->emb_fixed)
		return -EINVAL;
	switch (vkey) {
	case 1:		/* the 400-byte records, F-WR-087, F-WR-127 */
	case 2:
	case 3:		/* the 3.4 record form (spec 046 FR-021) */
	case 4:
	case 7:
		sz = s->emb_fixed;
		break;
	case 14:
		sz = (used + 7) & ~7U;
		if (schema == WB_SCHEMA_STREAM2 && sz < WB_STREAM2_MIN)
			sz = WB_STREAM2_MIN;
		if ((schema == WB_SCHEMA_STREAM1 ||
		     schema == WB_SCHEMA_STREAM2) &&
		    sz > REFS_WTREE_EMB_314_STREAM_MAX)
			return -E2BIG;
		break;
	default:
		return -EINVAL;
	}
	if (used > sz || sz > REFS_WBULK_EMB_MAX)
		return -E2BIG;
	*size = sz;
	return 0;
}

/* The tree being built */
struct wb {
	const struct refs_wbulk *a;
	u32 tsa_len;
	u8 pct;
	enum refs_wsep_table kind;
	u64 pages;		/* pages put, the root not counted */
	u64 rows;
};

/* One page of the level just built: what its parent needs */
struct wb_item {
	struct refs_pageref ref;
	u8 *sep;		/* separator behind it; NULL for the last */
	u16 seplen;
};

static void items_free(struct wb_item *it, u32 n)
{
	u32 i;

	for (i = 0; it && i < n; i++)
		refs_free(it[i].sep);
	refs_free(it);
}

/* Capacity of an empty page, as refs_wnode_cap() gives it */
static int cap_of(const struct wb *b, bool root, u32 *cap)
{
	u32 space;
	int ret;

	ret = refs_wnode_geometry(b->a->v, root, root ? b->tsa_len : 0, NULL,
				  &space);
	if (ret)
		return ret;
	*cap = space - REFS_WNODE_IHDR;
	return 0;
}

/*
 * The cut of sizes[lo, hi) into two groups with the least difference in
 * bytes (each row counting its slot), both within @cap; false when none
 */
static bool balance(const u32 *sizes, u32 lo, u32 hi, u64 cap, u32 *at)
{
	u64 total = 0, left = 0, best = ~0ULL;
	u32 i;
	bool ok = false;

	for (i = lo; i < hi; i++)
		total += (u64)sizes[i] + REFS_WNODE_SLOT;
	for (i = lo; i + 1 < hi; i++) {
		u64 right, diff;

		left += (u64)sizes[i] + REFS_WNODE_SLOT;
		right = total - left;
		if (left > cap || right > cap)
			continue;
		diff = left > right ? left - right : right - left;
		if (diff < best) {
			best = diff;
			*at = i + 1;
			ok = true;
		}
	}
	return ok;
}

/*
 * Cuts @m entries of the given sizes into nodes: filled to @pct of @cap, at
 * least two entries when two fit, the last node balanced with the one before
 * it when it is under a quarter, and never a single node (the caller
 * checked that the whole did not fit the root page). @starts gets the
 * first entry of every node and then @m; room for @m + 1 entries.
 */
static u32 pack(const u32 *sizes, u32 m, u64 cap, u8 pct, u32 *starts)
{
	u64 target = cap * pct / 100;
	u32 i = 0, ng = 0, at;

	while (i < m) {
		u64 acc = 0;
		u32 cnt = 0;

		starts[ng++] = i;
		while (i < m) {
			u64 need = (u64)sizes[i] + REFS_WNODE_SLOT;

			if (cnt && acc + need > target &&
			    !(cnt < WB_MIN_ROWS && acc + need <= cap))
				break;
			acc += need;
			cnt++;
			i++;
		}
	}
	starts[ng] = m;
	if (ng >= 2) {
		u64 last = 0;

		for (i = starts[ng - 1]; i < m; i++)
			last += (u64)sizes[i] + REFS_WNODE_SLOT;
		if (last < cap / WB_MIN_SHARE &&
		    balance(sizes, starts[ng - 2], m, cap, &at))
			starts[ng - 1] = at;
	} else if (m >= 2 && balance(sizes, 0, m, cap, &at)) {
		starts[1] = at;
		starts[2] = m;
		ng = 2;
	}
	return ng;
}

static int put_node(const struct wb *b, struct refs_wnode *n,
		    struct refs_pageref *ref)
{
	int ret = b->a->ops->put(b->a->ops_ctx, n, NULL, ref);

	refs_wnode_release(n);
	return ret;
}

/* A node of the tree: a leaf or an inner node, never the root */
static int node_init(const struct wb *b, struct refs_wnode *n, u8 level,
		     bool root)
{
	return refs_wnode_init(n, b->a->v, b->a->table_id, b->a->schema, level,
			       root, root ? b->a->tsa : NULL,
			       root ? b->tsa_len : 0, b->a->cmp, b->a->cmp_ctx);
}

/* The root node's counters and its volume value, then the page */
static int put_root(struct wb *b, struct refs_wnode *n,
		    struct refs_pageref *ref)
{
	n->pages_below = b->pages;
	n->tree_rows = b->rows;
	if (b->a->vol_value)
		n->vol_value = b->a->vol_value;
	n->root16 = b->a->root16;
	return put_node(b, n, ref);
}

/* The separator between leaf rows @l and @r (F-WR-050, F-BTREE-061) */
static int make_sep(const struct wb *b, const struct refs_row *l,
		    const struct refs_row *r, struct wb_item *it)
{
	u16 max = l->key_len > REFS_WSEP_VCN_KEY_LEN ? l->key_len :
		  REFS_WSEP_VCN_KEY_LEN;
	int ret;

	it->sep = refs_alloc(max);
	if (!it->sep)
		return -ENOMEM;
	ret = refs_wsep_key(b->kind, b->a->upcase, b->a->cmp, b->a->cmp_ctx,
			    l->key, l->key_len, r->key, r->key_len, it->sep,
			    max, &it->seplen);
	if (ret) {
		refs_free(it->sep);
		it->sep = NULL;
	}
	return ret;
}

/* Rows in strictly rising order under the table's order */
static int check_order(const struct refs_wbulk *a, const struct refs_row *rows,
		       u32 n)
{
	u32 i;
	int c, ret;

	for (i = 0; i < n; i++) {
		if ((rows[i].key_len && !rows[i].key) ||
		    (rows[i].val_len && !rows[i].val))
			return -EINVAL;
		if (!i)
			continue;
		ret = a->cmp(a->cmp_ctx, rows[i - 1].key, rows[i - 1].key_len,
			     rows[i].key, rows[i].key_len, &c);
		if (ret)
			return ret;
		if (!c)
			return -EEXIST;
		if (c > 0)
			return -EINVAL;
	}
	return 0;
}

/* An array allocation with the size product checked for overflow */
static void *alloc_array(size_t n, size_t size, bool zero)
{
	if (size && n > SIZE_MAX / size)
		return NULL;
	return zero ? refs_zalloc(n * size) : refs_alloc(n * size);
}

/* The leaves, bottom of the tree; the items are the pages put */
static noinline_for_stack int build_leaves(struct wb *b,
					   const struct refs_row *rows, u32 n,
					   const u32 *sizes, const u32 *starts,
					   u32 ng, struct wb_item **out)
{
	struct wb_item *it = alloc_array(ng, sizeof(*it), true);
	u32 g, i;
	int ret = 0;

	if (!it)
		return -ENOMEM;
	for (g = 0; g < ng && !ret; g++) {
		struct refs_wnode nd;

		ret = node_init(b, &nd, 0, false);
		for (i = starts[g]; !ret && i < starts[g + 1]; i++)
			ret = refs_wnode_add(&nd, rows[i].key, rows[i].key_len,
					     rows[i].val, rows[i].val_len,
					     rows[i].flags);
		if (!ret)
			ret = put_node(b, &nd, &it[g].ref);
		else
			refs_wnode_release(&nd);
		if (!ret) {
			b->pages++;
			if (g + 1 < ng)
				ret = make_sep(b, &rows[starts[g + 1] - 1],
					       &rows[starts[g + 1]], &it[g]);
		}
	}
	if (ret) {
		items_free(it, ng);
		return ret;
	}
	*out = it;
	return 0;
}

/* Row size of every item in an inner node: its separator, the reference */
static int item_sizes(const struct wb *b, const struct wb_item *it, u32 m,
		      u32 **out)
{
	struct refs_wnode sc;
	u32 *sizes = alloc_array(m ? m : 1, sizeof(*sizes), false);
	u32 i;
	int ret;

	if (!sizes)
		return -ENOMEM;
	ret = node_init(b, &sc, 1, false);
	if (ret) {
		refs_free(sizes);
		return ret;
	}
	for (i = 0; i < m; i++)
		sizes[i] = refs_wnode_row_size(&sc, it[i].sep ? it[i].seplen : 0,
					       REFS_REF_ROW_SIZE);
	refs_wnode_release(&sc);
	*out = sizes;
	return 0;
}

/* One inner node over items [from, to) */
static noinline_for_stack int build_inner(struct wb *b,
					  const struct wb_item *it, u32 from,
					  u32 to, u8 level, bool root,
					  struct refs_pageref *ref)
{
	struct refs_wnode nd;
	u32 i;
	int ret;

	ret = node_init(b, &nd, level, root);
	for (i = from; !ret && i < to; i++)
		ret = refs_wnode_add_child(&nd, it[i].sep, it[i].sep ?
					   it[i].seplen : 0, &it[i].ref,
					   i + 1 == to);
	if (ret) {
		refs_wnode_release(&nd);
		return ret;
	}
	return root ? put_root(b, &nd, ref) : put_node(b, &nd, ref);
}

/* The levels above the leaves, up to the root */
static noinline_for_stack int build_upper(struct wb *b, struct wb_item *it,
					  u32 m, struct refs_pageref *root)
{
	u32 rcap, cap;
	u8 level = 1;
	int ret;

	ret = cap_of(b, true, &rcap);
	if (!ret)
		ret = cap_of(b, false, &cap);
	while (!ret) {
		u32 *sizes = NULL, *starts = NULL, ng, g;
		struct wb_item *up = NULL;
		u64 total = 0;
		u32 i;

		/* the reader refuses a page at level REFS_MAX_DEPTH */
		if (level >= REFS_MAX_DEPTH) {
			ret = -E2BIG;
			break;
		}
		ret = item_sizes(b, it, m, &sizes);
		if (ret)
			break;
		for (i = 0; i < m; i++)
			total += (u64)sizes[i] + REFS_WNODE_SLOT;
		if (total <= rcap) {
			refs_free(sizes);
			ret = build_inner(b, it, 0, m, level, true, root);
			break;
		}
		starts = alloc_array((size_t)m + 1, sizeof(*starts), false);
		if (!starts) {
			refs_free(sizes);
			ret = -ENOMEM;
			break;
		}
		ng = pack(sizes, m, cap, b->pct, starts);
		if (ng < 2 || ng >= m) {
			/* one entry per node would never reach a root */
			ret = -E2BIG;
			goto next;
		}
		up = alloc_array(ng, sizeof(*up), true);
		if (!up) {
			ret = -ENOMEM;
			goto next;
		}
		for (g = 0; g < ng && !ret; g++) {
			const struct wb_item *last = &it[starts[g + 1] - 1];

			ret = build_inner(b, it, starts[g], starts[g + 1], level,
					  false, &up[g].ref);
			if (ret)
				break;
			b->pages++;
			if (last->sep) {
				up[g].sep = refs_alloc(last->seplen);
				if (!up[g].sep) {
					ret = -ENOMEM;
					break;
				}
				memcpy(up[g].sep, last->sep, last->seplen);
				up[g].seplen = last->seplen;
			}
		}
next:
		refs_free(sizes);
		refs_free(starts);
		items_free(it, m);
		it = up;
		m = ng;
		level++;
		if (ret) {
			items_free(it, m);
			return ret;
		}
	}
	items_free(it, m);
	return ret;
}

/* A table that fits the root page: one root leaf */
static noinline_for_stack int build_root_leaf(struct wb *b,
					      const struct refs_row *rows, u32 n,
					      struct refs_pageref *root)
{
	struct refs_wnode nd;
	u32 i;
	int ret;

	ret = node_init(b, &nd, 0, true);
	for (i = 0; !ret && i < n; i++)
		ret = refs_wnode_add(&nd, rows[i].key, rows[i].key_len,
				     rows[i].val, rows[i].val_len,
				     rows[i].flags);
	if (ret) {
		refs_wnode_release(&nd);
		return ret;
	}
	return put_root(b, &nd, root);
}

/**
 * refs_wtree_bulk() - build a whole table from sorted rows
 * @a: the table and where the pages go (struct refs_wbulk)
 * @rows: the leaf rows in strictly rising key order under @a->cmp; keyed
 *	tables (F-BTREE-066) hold their key at the start of the value; the
 *	arrays are not kept
 * @n: their number, 0 for an empty table
 * @root: set to the reference refs_wtree_ops.put returned for the root
 * @pages_below: set to the pages below the root (F-BTREE-023), or NULL
 * @tree_rows: set to the leaf rows, @n (F-BTREE-024), or NULL
 *
 * The leaves are filled to @a->fill_pct of a page (90 %, the owner's choice)
 * from the left, the inner levels the same way from the leaf separators
 * (refs_wsep_key(): names of a directory cut as F-WR-050 says, other keys
 * the left page's last key), and the root last, with exact counters. A
 * table that fits the root page is one root leaf (flag 0x2); otherwise the
 * root is an inner node (0x3) over at least two pages. Every page is a
 * new page (put with no old reference). After an error pages may have been
 * put: the caller aborts the transaction.
 *
 * Return: 0; -EINVAL for rows out of order or a bad argument, -EEXIST for
 * two equal keys, -E2BIG for a row no page holds or more than
 * REFS_WBULK_MAX_ROWS rows, -EOPNOTSUPP for a schema
 * without a table-specific area length when @a->tsa_len is 0, or the error
 * of put.
 */
int refs_wtree_bulk(const struct refs_wbulk *a, const struct refs_row *rows,
		    u32 n, struct refs_pageref *root, u64 *pages_below,
		    u64 *tree_rows)
{
	struct wb b = { .a = a };
	struct refs_wnode sc;
	struct wb_item *items = NULL;
	u32 *sizes = NULL, *starts = NULL, cap, rcap, ng, i;
	u64 total = 0;
	int ret;

	if (!a || !a->v || !a->ops || !a->ops->put || !a->cmp || !root ||
	    (n && !rows) || a->fill_pct > 100)
		return -EINVAL;
	if (n > REFS_WBULK_MAX_ROWS)
		return -E2BIG;
	b.pct = a->fill_pct ? a->fill_pct : REFS_WBULK_FILL_DEFAULT;
	b.tsa_len = a->tsa_len;
	if (!b.tsa_len) {
		ret = refs_wbulk_tsa_len(a->schema, &b.tsa_len);
		if (ret)
			return ret;
	}
	b.kind = refs_wsep_table_of(a->schema);
	ret = check_order(a, rows, n);
	if (!ret)
		ret = cap_of(&b, false, &cap);
	if (!ret)
		ret = cap_of(&b, true, &rcap);
	if (!ret)
		ret = node_init(&b, &sc, 0, false);
	if (ret)
		return ret;
	sizes = alloc_array(n ? n : 1, sizeof(*sizes), false);
	starts = alloc_array((size_t)n + 2, sizeof(*starts), false);
	if (!sizes || !starts) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n && !ret; i++) {
		ret = refs_wnode_new_size(&sc, rows[i].key, rows[i].key_len,
					  rows[i].val, rows[i].val_len,
					  rows[i].flags, &sizes[i]);
		total += (u64)sizes[i] + REFS_WNODE_SLOT;
	}
	if (ret)
		goto out;
	b.rows = n;
	if (total <= rcap) {
		ret = build_root_leaf(&b, rows, n, root);
		goto done;
	}
	ng = pack(sizes, n, cap, b.pct, starts);
	if (ng < 1) {
		ret = -E2BIG;
		goto out;
	}
	ret = build_leaves(&b, rows, n, sizes, starts, ng, &items);
	if (!ret) {
		ret = build_upper(&b, items, ng, root);
		items = NULL;
	}
done:
	if (!ret) {
		if (pages_below)
			*pages_below = b.pages;
		if (tree_rows)
			*tree_rows = b.rows;
	}
out:
	refs_wnode_release(&sc);
	refs_free(sizes);
	refs_free(starts);
	return ret;
}

/*
 * Is this a name row of a record: value inside the key (F-BTREE-067). The
 * same predicate as the tree writer's, so that the sizes the bulk builder
 * counts are the sizes the page builder lays out.
 */
static bool name_row(const struct refs_wbulk *a, const struct refs_row *r)
{
	return refs_wnode_inkey_schema(refs_wver_key(a->v), a->schema) &&
	       refs_wnode_inkey_row(r->key, r->key_len, r->val, r->val_len,
				    r->flags);
}

/*
 * A 3.14 stream table root at level 0 has delta keys with base 0 when every
 * row's first u64 fits 16 bits (F-WR-118); an empty one stays plain (no
 * fact for it)
 */
static bool emb_delta(const struct refs_wbulk *a, const struct refs_row *rows,
		      u32 n)
{
	u32 i;

	if (refs_wver_key(a->v) != 14 || !n ||
	    (a->schema != WB_SCHEMA_STREAM1 && a->schema != WB_SCHEMA_STREAM2))
		return false;
	for (i = 0; i < n; i++)
		if (rows[i].key_len < 8 || refs_le64(rows[i].key) > 0xFFFF)
			return false;
	return true;
}

/*
 * The embedded value from the root page @pg of @n rows: the same bytes as
 * the page's root part (index root, area, index header, rows), the key
 * index moved to the end of the value and the free gap in between
 * (F-WR-095); the size by the version's rule (refs_wbulk_emb_size()) or
 * @a->emb_size
 */
static int emb_from_page(const struct refs_wpage *pg, const struct refs_wbulk *a,
			 u32 tsa_len, u32 n, u8 *out, u32 outmax, u32 *len)
{
	u32 ptr, head, size, used, ks;
	u8 *h;
	int ret;

	/* what the value needs: index root, area, index header, rows, key index */
	ptr = REFS_IROOT_MIN_FIXED + tsa_len;
	head = ptr + pg->rows_end;
	used = head + REFS_KIDX_ENTRY_SIZE * n;
	if (a->emb_size) {
		size = a->emb_size;
		ret = size % 8 || size > REFS_WBULK_EMB_MAX ? -EINVAL :
		      used > size ? -E2BIG : 0;
	} else {
		ret = refs_wbulk_emb_size(refs_wver_key(a->v), a->schema, used, &size);
	}
	if (!ret && size > outmax)
		ret = -ENOSPC;
	if (ret)
		return ret;
	memset(out, 0, size);
	memcpy(out, pg->data + REFS_HDR_SIZE, head);
	ks = size - ptr - REFS_KIDX_ENTRY_SIZE * n;
	memcpy(out + ptr + ks,
	       pg->data + pg->ihdr + (pg->size - pg->ihdr) -
	       REFS_KIDX_ENTRY_SIZE * n, REFS_KIDX_ENTRY_SIZE * n);
	refs_put_le16(out + WB_IROOT16_OFF, a->root16);
	h = out + ptr;
	refs_put_le32(h + WB_IHDR_FREE_OFF, ks - pg->rows_end);
	refs_put_le32(h + REFS_IHDR_KIDX_START_OFF, ks);
	refs_put_le32(h + REFS_IHDR_KIDX_END_OFF, size - ptr);
	*len = size;
	return 0;
}

/*
 * The embedded value on 1.x: the page builder made it as it is (struct
 * refs_wpage_form_v1x), behind a page header the value does not have
 */
static int emb_v1x(const struct refs_wpage *pg, u8 *out, u32 outmax, u32 *len)
{
	u32 size = pg->size - REFS_V1X_HDR_SIZE;

	if (pg->size == REFS_V1X_BLOCK_SIZE)
		return -EINVAL;		/* the root of a table of pages */
	if (size > outmax)
		return -ENOSPC;
	memcpy(out, pg->data + REFS_V1X_HDR_SIZE, size);
	*len = size;
	return 0;
}

/**
 * refs_wbulk_embedded() - build the embedded root of a record
 * @a: the table: geometry, schema, table-specific area (the standard
 *	information of a record, F-WR-095), volume value; @a->ops and @a->cmp
 *	are not used
 * @rows: the rows in the order the record keeps them, as given; a row whose
 *	value is the key without its first 8 bytes is laid out in that form on
 *	3.7 and 3.14 (F-BTREE-067); a nested embedded root has flag 0x1
 *	(never on 3.4, where the flag is not used)
 * @n: their number
 * @out: gets the value: index root at +0x00 with the index header behind
 *	the area, the rows, the free gap, the key index ending at the end of
 *	the value (F-WR-095)
 * @outmax: room in @out
 * @len: set to the value's size: refs_wbulk_emb_size()
 *
 * The root is a node of its own: level 0, node flag 0x2 (and 0x4 for the
 * schemas of F-WR-077, 0x8 for a 3.14 stream table whose start VCNs fit 16
 * bits, F-WR-118), pages below 0, row count @n (F-BTREE-023,
 * F-BTREE-024). On 1.x the root has the size and the second index root of its
 * schema (F-V1X-051). The caller puts the value into the row of the record
 * (flag 0x1 on 3.7 and 3.14, F-BTREE-047, 0x8 on 1.x) and checks the area's
 * content.
 *
 * Return: 0; -EINVAL for a schema without a record size rule or a bad
 * argument; -E2BIG when the rows do not fit the fixed size (3.4, 3.7) or
 * REFS_WBULK_EMB_MAX; -ENOSPC when @outmax is too small.
 */
int refs_wbulk_embedded(const struct refs_wbulk *a, const struct refs_row *rows,
			u32 n, u8 *out, u32 outmax, u32 *len)
{
	struct refs_wpage_args pa = {};
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 tsa_len = a ? a->tsa_len : 0, i;
	bool rf1x;
	int ret;

	if (!a || !a->v || !out || !len || (n && !rows))
		return -EINVAL;
	if (!tsa_len) {
		ret = refs_wbulk_tsa_len(a->schema, &tsa_len);
		if (ret)
			return ret;
	}
	pa.v = a->v;
	pa.table_id = a->table_id;
	pa.schema = a->schema;
	pa.root = true;
	pa.lcns = lcns;
	pa.vol_value = a->vol_value;
	pa.pages_below = 0;
	pa.tree_rows = n;
	pa.tsa = a->tsa;
	pa.tsa_len = tsa_len;
	pa.delta_keys = !a->plain_keys && emb_delta(a, rows, n);
	rf1x = refs_wver_rf1x(refs_wver_key(a->v));
	if (rf1x) {
		pa.own = a->own;
		pa.root_flags = a->own ? 0 : REFS_V1X_IROOT_LAST;
		pa.root16 = a->root16;
	}
	ret = refs_wpage_init(&pg, &pa);
	for (i = 0; !ret && i < n; i++) {
		ret = name_row(a, &rows[i]) ?
		      refs_wpage_add_row_inkey(&pg, &rows[i]) :
		      refs_wpage_add_row(&pg, &rows[i]);
		/* more rows than a page holds: far beyond an embedded root */
		if (ret == -ENOSPC)
			ret = -E2BIG;
	}
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret)
		ret = rf1x ? emb_v1x(&pg, out, outmax, len) :
			     emb_from_page(&pg, a, tsa_len, n, out, outmax, len);
	refs_wpage_free(&pg);
	return ret;
}

/**
 * refs_wnode_emit_emb() - the embedded value of a root node (2.1)
 * @n: a root node: its rows, table-specific area, counters, level and
 *	volume value; an inner root's rows name the pages below it
 * @out: gets the value as refs_wbulk_embedded() lays it out (F-WR-095)
 * @outmax: room in @out
 * @len: set to the value's size: fixed on 3.4 and 3.7, fit to size on 3.14
 *	(refs_wbulk_emb_size())
 *
 * What the tree writer writes in place of a root page when the root of the
 * tree is embedded in a row value (F-REC-002): index root (pages below and
 * row count as @n holds them, F-BTREE-023, F-BTREE-024), node flags 0x2
 * for a leaf, 0x3 for an inner root (the root of a multi-level stream
 * table or record, F-WR-054, F-WR-114), plus 0x4 for the schemas of
 * F-WR-077 and the key index form of @n (@n->delta, F-WR-118). On 1.x the
 * value ends with the second index root of @n->own, or with zeros in a
 * directory's record (F-V1X-051). The caller puts the value into its row.
 *
 * Return: 0; -EINVAL for a node that is not a root or a schema without a
 * record size rule; -E2BIG when the rows do not fit the fixed size (3.4,
 * 3.7) or REFS_WBULK_EMB_MAX; -ENOSPC when @outmax is too small; or the
 * page builder's error.
 */
int refs_wnode_emit_emb(const struct refs_wnode *n, u8 *out, u32 outmax,
			u32 *len)
{
	struct refs_wpage_args pa;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	int ret;

	if (!n || !n->root || !n->v || !out || !len)
		return -EINVAL;
	refs_wnode_args(n, &pa);
	pa.lcns = lcns;
	ret = refs_wpage_init(&pg, &pa);
	if (!ret)
		ret = refs_wnode_emit(n, &pg);
	if (ret == -ENOSPC)
		ret = -E2BIG;
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret && refs_wver_rf1x(refs_wver_key(n->v))) {
		ret = emb_v1x(&pg, out, outmax, len);
	} else if (!ret) {
		struct refs_wbulk a = { .v = n->v, .schema = n->schema,
					.root16 = n->root16 };

		ret = emb_from_page(&pg, &a, n->tsa_len, n->nrows, out, outmax,
				    len);
	}
	refs_wpage_free(&pg);
	return ret;
}
