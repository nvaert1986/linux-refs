// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wnode.c - the B+ tree writer's in-memory page (spec 032 T002 to
 * T005). A node holds copies of the live rows of one page, in key order,
 * and the arithmetic of F-BTREE-062 for the free space; the page builder
 * (refs_wpage.c) turns it back into bytes.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Writer choices, not format facts:
 *  - a node holds live rows only: dead rows (flag 0x4, F-BTREE-048) are
 *    counted at load and never copied, so a page that is rewritten comes
 *    out compacted and in key order (F-WR-073 lets a writer do that at
 *    every rewrite; Windows compacts on demand);
 *  - a row is sized as the page builder lays it out: header, key, value at
 *    the next multiple of 8, the key-in-value form of F-BTREE-066, or the
 *    name row of a 3.7 or 3.14 record with its value inside the key
 *    (F-BTREE-067), which is recognised by its content (a 0x39 key whose
 *    value is the key without its first 8 bytes);
 *  - a row that cannot fit an empty page (size + 4 above the capacity) is
 *    refused with -E2BIG when it is added;
 *  - a node may hold more rows than a page takes (used above the capacity)
 *    while a split is worked out; only refs_wnode_emit() fails then;
 *  - a root whose fixed area is not 0x28 bytes is refused at load, as the
 *    page builder writes none; so is a ReFS 1.x root whose key index does
 *    not end where F-V1X-051 says, or whose second index root is not of
 *    its form (refs_w1x_own.c); compact
 *    rows (F-BTREE-049) are held in leaves of stream tables only, the
 *    whole row as the value (2.1, spec 035);
 *  - no more than REFS_WNODE_MAX_ROWS rows, and no row whose key and value
 *    together exceed a page.
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wnode.h"
#include "refs_wver.h"

/* Row flag 0x4: a dead row (F-BTREE-048) */
#define REFS_ROW_FLAG_DEAD	0x0004
/* Name rows of records (F-BTREE-067): key +0x0C holds the attribute type */
#define REFS_WNODE_NAME_TYPE_OFF	0x0C
#define REFS_WNODE_NAME_TYPE		0x39
#define REFS_WNODE_NAME_SKIP		8U
#define REFS_WNODE_NAME_MIN		0x10
/* Index root +0x14: the volume-wide value, 2 on a new root (F-BTREE-022) */
#define REFS_WNODE_VOLVAL_OFF	0x14
#define REFS_WNODE_VOLVAL_DEF	2
#define REFS_WNODE_ROOT16_OFF	0x16	/* F-BTREE-065 */
#define REFS_WNODE_ROOTFL_OFF	0x08	/* F-BTREE-019, F-V1X-049 */

/**
 * refs_wnode_geometry() - page size and usable space of a node
 * @v: geometry of the volume
 * @root: the page is a root page (it carries an index root)
 * @tsa_len: length of the table-specific area of a root, a multiple of 8
 *	(F-BTREE-025), at least 8 on a root; 0 otherwise
 * @page_size: set to the page size, 16 KiB at 4 KiB clusters and 64 KiB at
 *	64 KiB clusters (F-BTREE-010); may be NULL
 * @space: set to the bytes from the index header to the end of the page;
 *	may be NULL
 *
 * The rows and the key index share the @space less the 0x28 bytes of the
 * index header (see refs_wnode_cap()).
 *
 * On 1.x (16 KiB blocks, an index header of 0x20 bytes) only for a page
 * below a root: where the key index of a root ends depends on the schema
 * (refs_wpage_form_v1x(), used by refs_wnode_init()).
 *
 * Return: 0, -EOPNOTSUPP for a 1.x root, -EINVAL for any other geometry
 * or an area the page builder refuses.
 */
int refs_wnode_geometry(const struct refs_vbr *v, bool root, u32 tsa_len,
			u32 *page_size, u32 *space)
{
	u32 ihdr;

	if (!v)
		return -EINVAL;
	if (v->v1x) {
		if (root)
			return -EOPNOTSUPP;
		if (tsa_len || v->page_size != REFS_V1X_BLOCK_SIZE)
			return -EINVAL;
		if (page_size)
			*page_size = REFS_V1X_BLOCK_SIZE;
		if (space)
			*space = REFS_V1X_BLOCK_SIZE - REFS_V1X_HDR_SIZE -
				 REFS_PAGE_NONROOT_IHDR_PTR;
		return 0;
	}
	if (!((v->cluster_size == 4096 && v->clusters_per_page == 4 &&
	       v->page_size == REFS_PAGE_SIZE_4K) ||
	      (v->cluster_size == 65536 && v->clusters_per_page == 1 &&
	       v->page_size == REFS_PAGE_SIZE_64K)))
		return -EINVAL;
	if (tsa_len % 8 || tsa_len > REFS_WPAGE_MAX_TSA ||
	    (root ? !tsa_len : tsa_len))
		return -EINVAL;
	ihdr = REFS_PAGE_IHDR_PTR_OFF +
	       (root ? REFS_IROOT_MIN_FIXED + tsa_len :
		       REFS_PAGE_NONROOT_IHDR_PTR);
	if (page_size)
		*page_size = v->page_size;
	if (space)
		*space = v->page_size - ihdr;
	return 0;
}

/*
 * A 1.x root: its space, flags and second index root by the kind of table
 * (F-V1X-049, F-V1X-051). A record starts as a file's.
 */
static int init_root_v1x(struct refs_wnode *n, u32 schema, u32 tsa_len,
			 u32 *page_size, u32 *space)
{
	const struct refs_wpage_form_v1x *f = refs_wpage_form_v1x(schema);
	u32 total;
	int ret;

	if (!f)
		return -EOPNOTSUPP;
	if (tsa_len != f->root_size - (u32)REFS_IROOT_MIN_FIXED)
		return -EINVAL;
	*page_size = REFS_V1X_BLOCK_SIZE;
	*space = f->kidx_end;
	n->root_flags = f->own == REFS_WPAGE_OWN_NONE;
	if (f->own == REFS_WPAGE_OWN_NONE)
		return 0;
	total = f->emb_len ? f->emb_len :
			     REFS_V1X_BLOCK_SIZE - REFS_V1X_HDR_SIZE;
	n->own = refs_zalloc(sizeof(*n->own));
	if (!n->own)
		return -ENOMEM;
	ret = refs_w1x_own_init(n->own, total - f->root_size - f->kidx_end);
	if (ret)
		refs_wnode_no_own(n);
	return ret;
}

/**
 * refs_wnode_no_own() - make a 1.x record root one without own clusters
 * @n: the root node
 *
 * A directory's record has no second index root (F-V1X-051): index root
 * +0x08 becomes 1. A new record root starts as a file's.
 */
void refs_wnode_no_own(struct refs_wnode *n)
{
	refs_w1x_own_release(n->own);
	refs_free(n->own);
	n->own = NULL;
	n->root_flags |= 1;
}

/**
 * refs_wnode_init() - an empty node
 * @n: the node; its contents are overwritten
 * @v: geometry of the volume; it must outlive the node
 * @table_id: the table (F-BTREE-008)
 * @schema: schema ID of the table (F-BTREE-020); decides the row form of
 *	a leaf (refs_wpage_schema_keyed())
 * @level: 0 for a leaf
 * @root: a root page
 * @tsa: the table-specific area of a root, copied, or NULL for zeros
 * @tsa_len: its length (see refs_wnode_geometry())
 * @cmp: key order of the table; the add, search and remove functions need
 *	it
 * @cmp_ctx: passed to @cmp
 *
 * Release with refs_wnode_release().
 *
 * Return: 0, -ENOMEM, or the error of refs_wnode_geometry().
 */
int refs_wnode_init(struct refs_wnode *n, const struct refs_vbr *v,
		    u64 table_id, u32 schema, u8 level, bool root,
		    const u8 *tsa, u32 tsa_len, refs_key_cmp cmp,
		    const void *cmp_ctx)
{
	u32 page_size, space;
	int ret;

	if (!n)
		return -EINVAL;
	memset(n, 0, sizeof(*n));
	if (level > REFS_WPAGE_MAX_LEVEL)
		return -EINVAL;
	if (v && root && v->v1x)
		ret = init_root_v1x(n, schema, tsa_len, &page_size, &space);
	else
		ret = refs_wnode_geometry(v, root, tsa_len, &page_size, &space);
	if (ret)
		return ret;
	if (tsa_len) {
		n->tsa = refs_zalloc(tsa_len);
		if (!n->tsa) {
			refs_wnode_release(n);
			return -ENOMEM;
		}
		if (tsa)
			memcpy(n->tsa, tsa, tsa_len);
	}
	n->v = v;
	n->page_size = page_size;
	n->space = space;
	n->tsa_len = tsa_len;
	n->level = level;
	n->root = root;
	n->schema = schema;
	n->keyed = !level && refs_wpage_leaf_keyed(refs_wver_key(v), schema);
	n->inkey_rule = !level && refs_wnode_inkey_schema(refs_wver_key(v), schema);
	n->table_id = table_id;
	n->cmp = cmp;
	n->cmp_ctx = cmp_ctx;
	n->vol_value = root ? REFS_WNODE_VOLVAL_DEF : 0;
	return 0;
}

/**
 * refs_wnode_release() - free a node's rows and buffers
 * @n: the node, or NULL
 */
void refs_wnode_release(struct refs_wnode *n)
{
	u32 i;

	if (!n)
		return;
	for (i = 0; i < n->nrows; i++)
		refs_free(n->rows[i].key);
	refs_free(n->rows);
	refs_free(n->tsa);
	refs_w1x_own_release(n->own);
	refs_free(n->own);
	memset(n, 0, sizeof(*n));
}

/**
 * refs_wnode_keep_root() - a new root node takes over what the old one keeps
 * @n: a root node of the same table, from refs_wnode_init()
 * @old: the root it replaces, not written any more
 *
 * The words of the index root a change of level does not touch (+0x08,
 * +0x14, +0x16), the room of a root in a row value, and on 1.x the table's
 * clusters, which move from @old to @n.
 */
void refs_wnode_keep_root(struct refs_wnode *n, struct refs_wnode *old)
{
	if (old->space < n->space)
		n->space = old->space;
	n->vol_value = old->vol_value;
	n->root16 = old->root16;
	n->root_flags = old->root_flags;
	refs_w1x_own_release(n->own);
	refs_free(n->own);
	n->own = old->own;
	old->own = NULL;
}

/**
 * refs_wnode_clone() - copy a node, rows and all
 * @dst: set to the copy; the caller releases it with refs_wnode_release()
 * @src: the node
 *
 * The copy owns its rows, its table-specific area and everything else it
 * points to, and keeps every field of @src, the counters and the reference
 * of the page it was loaded from included. It needs no key order.
 *
 * Return: 0, -EINVAL for a bad argument, or -ENOMEM (@dst is then empty).
 */
int refs_wnode_clone(struct refs_wnode *dst, const struct refs_wnode *src)
{
	u32 i;
	int ret;

	if (!dst || !src)
		return -EINVAL;
	ret = refs_wnode_init(dst, src->v, src->table_id, src->schema,
			      src->level, src->root, src->tsa, src->tsa_len,
			      src->cmp, src->cmp_ctx);
	if (ret)
		return ret;
	dst->vol_value = src->vol_value;
	dst->root16 = src->root16;
	dst->root_flags = src->root_flags;
	if (!src->own && dst->own) {
		refs_w1x_own_release(dst->own);
		refs_free(dst->own);
		dst->own = NULL;
	} else if (src->own) {
		refs_w1x_own_release(dst->own);
		ret = refs_w1x_own_copy(dst->own, src->own);
		if (ret) {
			refs_wnode_release(dst);
			return ret;
		}
	}
	dst->pages_below = src->pages_below;
	dst->tree_rows = src->tree_rows;
	dst->ref = src->ref;
	dst->has_ref = src->has_ref;
	dst->dead_rows = src->dead_rows;
	dst->dead_bytes = src->dead_bytes;
	dst->delta = src->delta;
	dst->base = src->base;
	if (!src->nrows)
		return 0;
	dst->rows = refs_zalloc(sizeof(*dst->rows) * src->nrows);
	if (!dst->rows) {
		refs_wnode_release(dst);
		return -ENOMEM;
	}
	dst->cap = src->nrows;
	for (i = 0; i < src->nrows; i++) {
		const struct refs_wrow *s = &src->rows[i];
		size_t len = (size_t)s->key_len + s->val_len;
		u8 *b = refs_alloc(len ? len : 1);

		if (!b) {
			refs_wnode_release(dst);
			return -ENOMEM;
		}
		memcpy(b, s->key, s->key_len);
		memcpy(b + s->key_len, s->val, s->val_len);
		dst->rows[i] = *s;
		dst->rows[i].key = b;
		dst->rows[i].val = b + s->key_len;
		dst->nrows = i + 1;
	}
	dst->used = src->used;
	return 0;
}

/**
 * refs_wnode_row_size() - size of an ordinary row in this node's page
 * @n: the node
 * @key_len: key length
 * @val_len: value length
 *
 * As the page builder lays it out: a multiple of 8 (F-BTREE-039), the
 * value at the next multiple of 8 behind the key, or the key-in-value form
 * in a leaf of a keyed schema (F-BTREE-066). The row also takes a 4-byte
 * key index slot, which is not part of this size. A name row of a record in
 * its own form is smaller (see refs_wnode_row_fits()).
 *
 * Return: the size, saturated at 0x7fffffff.
 */
u32 refs_wnode_row_size(const struct refs_wnode *n, u16 key_len, u32 val_len)
{
	return n->keyed ? refs_wpage_keyed_row_size(val_len) :
			  refs_wpage_row_size(key_len, val_len);
}

/**
 * refs_wnode_cap() - bytes the rows and their key index slots may take
 * @n: the node
 *
 * The space behind the index header, less the header (0x28 bytes, 0x20 on
 * 1.x): the sum
 * of (row size + 4) over the rows must not exceed it. The same arithmetic
 * as refs_wpage_add_row() applies.
 *
 * Return: the capacity.
 */
u32 refs_wnode_cap(const struct refs_wnode *n)
{
	/* a bare node without a volume (the split tests) is one of 3.x */
	return n->space - refs_wpage_ihdr_size(n->v ? refs_wver_key(n->v) : 0);
}

/**
 * refs_wnode_body() - the key index offset less 0x28 of the node as it is
 * @n: the node
 *
 * The number F-WR-050's split target is a share of (D): the offset of the
 * key index from the index header (the space less 4 bytes per row), less
 * the 0x28 bytes of the index header. A 3.4 page of 73 rows of a 4 KiB
 * volume has 15,996.
 *
 * Return: the capacity less 4 bytes per row, 0 when the rows overfill it.
 */
u32 refs_wnode_body(const struct refs_wnode *n)
{
	u64 slots = (u64)REFS_WNODE_SLOT * n->nrows;
	u32 cap = refs_wnode_cap(n);

	return cap > slots ? (u32)(cap - slots) : 0;
}

/**
 * refs_wnode_room() - free bytes of the page the node would make
 * @n: the node
 *
 * Free space as F-BTREE-062 counts it for a page without dead rows: the
 * gap between the row area end and the key index start. That is the
 * capacity less the sum of (row size + 4); a page whose rows fit has it
 * in index header +0x08.
 *
 * Return: the free bytes, 0 when the rows do not fit.
 */
u32 refs_wnode_room(const struct refs_wnode *n)
{
	u32 cap = refs_wnode_cap(n);

	return cap > n->used ? cap - n->used : 0;
}

/**
 * refs_wnode_fits() - does one more ordinary row fit the node's page
 * @n: the node
 * @key_len: key length of the row
 * @val_len: value length of the row
 *
 * Exactly when refs_wpage_add_row() would accept the row after the
 * node's rows: (row size + 4) added to what the rows take must not exceed
 * the capacity.
 *
 * Return: true when it fits.
 */
bool refs_wnode_fits(const struct refs_wnode *n, u16 key_len, u32 val_len)
{
	u64 size = refs_wnode_row_size(n, key_len, val_len);

	return (u64)n->used + size + REFS_WNODE_SLOT <= refs_wnode_cap(n);
}

/**
 * refs_wnode_inkey_schema() - may a leaf of this schema hold in-key name rows
 * @vkey: version key (refs_wver_key())
 * @schema: schema ID of the table
 *
 * Name rows laid out as F-BTREE-067 says (the value inside the key) exist on
 * 3.7 and 3.14, in the records of files and directories: schemas 0x1C0,
 * 0x1D0, 0x1E0 and 0x1F0. The one place that knows it, for the tree writer
 * and the bulk builder.
 *
 * Return: true when the schema has them.
 */
bool refs_wnode_inkey_schema(u8 vkey, u32 schema)
{
	return refs_wver_3x_from(vkey, 7) &&
	       (schema == 0x1C0 || schema == 0x1D0 || schema == 0x1E0 ||
		schema == 0x1F0);
}

/**
 * refs_wnode_inkey_row() - is this row the name row of a record in its in-key form
 * @key: the key
 * @klen: its length
 * @val: the value
 * @vlen: its length
 * @flags: the row flags
 *
 * Type 0x39 at key +0x0C, no row flags, the value equal to the key without
 * its first 8 bytes (F-BTREE-067, F-WR-043). Whether the table may hold such
 * a row is refs_wnode_inkey_schema() and a leaf that is not keyed.
 *
 * Return: true for a row in that form.
 */
bool refs_wnode_inkey_row(const u8 *key, u16 klen, const u8 *val, u32 vlen,
			  u16 flags)
{
	return !flags && klen >= REFS_WNODE_NAME_MIN &&
	       vlen == klen - REFS_WNODE_NAME_SKIP &&
	       refs_le16(key + REFS_WNODE_NAME_TYPE_OFF) == REFS_WNODE_NAME_TYPE &&
	       !memcmp(key + REFS_WNODE_NAME_SKIP, val, vlen);
}

/* Is this a name row of a record that has its value inside the key */
static bool inkey_form(const struct refs_wnode *n, const u8 *key, u16 klen,
		       const u8 *val, u32 vlen, u16 flags)
{
	return n->inkey_rule && refs_wnode_inkey_row(key, klen, val, vlen, flags);
}

/* The size of the row as it will be laid out, in the form it has */
static u32 size_of(const struct refs_wnode *n, const u8 *key, u16 klen,
		   const u8 *val, u32 vlen, u16 flags, bool *inkey)
{
	/* a compact row: its length rounded up to 8 (F-BTREE-069) */
	if (flags & REFS_ROW_FLAG_COMPACT) {
		*inkey = false;
		return (vlen + 7) & ~7U;
	}
	*inkey = inkey_form(n, key, klen, val, vlen, flags);
	if (*inkey)
		return refs_wpage_row_size(klen, 0);
	return refs_wnode_row_size(n, klen, vlen);
}

/**
 * refs_wnode_row_fits() - does a given row fit the node's page
 * @n: the node
 * @key: the key
 * @klen: its length
 * @val: the value
 * @vlen: its length
 *
 * As refs_wnode_fits(), for the row's own form: a name row of a record whose
 * value lies inside its key takes no more than header and key (F-BTREE-067).
 *
 * Return: true when it fits.
 */
bool refs_wnode_row_fits(const struct refs_wnode *n, const u8 *key, u16 klen,
			 const u8 *val, u32 vlen)
{
	bool inkey;
	u64 size = size_of(n, key, klen, val, vlen, 0, &inkey);

	return (u64)n->used + size + REFS_WNODE_SLOT <= refs_wnode_cap(n);
}

/* Rows that take part in the key order: an inner node's last row does not */
static u32 bound_rows(const struct refs_wnode *n)
{
	if (n->level && n->nrows &&
	    (n->rows[n->nrows - 1].flags & REFS_ROW_FLAG_LAST))
		return n->nrows - 1;
	return n->nrows;
}

/**
 * refs_wnode_search_by() - find a key in a node by an order of the caller's
 * @n: the node
 * @cmp: the order, with the node's comparator context; it must agree with
 *	the node's own but may call different keys equal
 * @key: the key
 * @klen: its length
 * @pos: as refs_wnode_search(): the first of the equal rows
 * @found: as refs_wnode_search()
 *
 * Return: 0, -EINVAL without an order, or its error.
 */
int refs_wnode_search_by(const struct refs_wnode *n, refs_key_cmp cmp,
			 const u8 *key, u16 klen, u32 *pos, bool *found)
{
	u32 lo = 0, hi = bound_rows(n);
	int c = 1, ret;

	if (!cmp)
		return -EINVAL;
	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		ret = cmp(n->cmp_ctx, n->rows[mid].key, n->rows[mid].key_len,
			  key, klen, &c);
		if (ret)
			return ret;
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	*pos = lo;
	if (found) {
		*found = false;
		if (lo < bound_rows(n)) {
			ret = cmp(n->cmp_ctx, n->rows[lo].key,
				  n->rows[lo].key_len, key, klen, &c);
			if (ret)
				return ret;
			*found = !c;
		}
	}
	return 0;
}

/**
 * refs_wnode_search() - find a key in a node
 * @n: the node, with a comparator
 * @key: the key
 * @klen: its length
 * @pos: set to the index of the first row whose key is not below @key (the
 *	place @key would go to); an inner node's last row is not searched
 * @found: set to whether that row's key equals @key; may be NULL
 *
 * Return: 0, -EINVAL without a comparator, or the comparator's error.
 */
int refs_wnode_search(const struct refs_wnode *n, const u8 *key, u16 klen,
		      u32 *pos, bool *found)
{
	return refs_wnode_search_by(n, n->cmp, key, klen, pos, found);
}

/* Checks a row against the node and gives its size */
static int row_check(const struct refs_wnode *n, const u8 *key, u16 klen,
		     const u8 *val, u32 vlen, u16 flags, u32 *size,
		     bool *inkey)
{
	if ((klen && !key) || (vlen && !val))
		return -EINVAL;
	if (flags & REFS_ROW_FLAG_COMPACT) {
		/*
		 * leaves of stream tables only (F-BTREE-054, F-REC-005; 0x120
		 * on 3.1 and 3.2: 24-byte extent rows, F-V31-012, F-WR-087)
		 */
		if (n->level || (n->schema != 0x1A0 && n->schema != 0x200 &&
				 n->schema != 0x120))
			return -EOPNOTSUPP;
		/* the whole row is the value, its key at +0x0C (F-BTREE-049) */
		if ((flags & REFS_CROW_REJECT) || vlen < REFS_CROW_MIN ||
		    vlen > 0xFFFF || refs_le16(val + REFS_ROW_FLAGS_OFF) != flags ||
		    refs_le16(val + REFS_CROW_LEN_OFF) != vlen ||
		    klen != REFS_CROW_KEY_LEN ||
		    memcmp(key, val + REFS_CROW_KEY_OFF, REFS_CROW_KEY_LEN))
			return -EINVAL;
		*size = size_of(n, key, klen, val, vlen, flags, inkey);
		return (u64)*size + REFS_WNODE_SLOT > refs_wnode_cap(n) ?
		       -E2BIG : 0;
	}
	if (n->level) {
		u32 rlen = refs_wpage_ref_size(refs_wver_key(n->v));
		struct refs_pageref ref;

		if ((flags & ~REFS_ROW_FLAG_LAST) || vlen != rlen)
			return -EINVAL;
		/* what the page builder demands of a child reference */
		if (refs_pageref_parse(val, vlen, rlen,
				       n->v->clusters_per_page, &ref) ||
		    ref.csum_type != refs_wr_page_csum_type())
			return -EINVAL;
	} else if (refs_wver_rf1x(refs_wver_key(n->v))) {
		if (flags & ~REFS_V1X_ROW_FLAG_EMBEDDED)
			return -EINVAL;
	} else {
		if (flags & ~REFS_ROW_FLAG_EMBEDDED)
			return -EINVAL;
		/* an embedded root: not on 3.4, a multiple of 8, >= 0x28 */
		if ((flags & REFS_ROW_FLAG_EMBEDDED) &&
		    (refs_wver_rf34(refs_wver_key(n->v)) || vlen % 8 ||
		     vlen < REFS_IROOT_MIN_FIXED))
			return -EINVAL;
	}
	if ((u64)klen + vlen > n->page_size)
		return -E2BIG;
	if (n->keyed && (vlen < klen || (klen && memcmp(key, val, klen))))
		return -EINVAL;
	*size = size_of(n, key, klen, val, vlen, flags, inkey);
	/* a row that does not fit an empty page cannot be written */
	if ((u64)*size + REFS_WNODE_SLOT > refs_wnode_cap(n))
		return -E2BIG;
	return 0;
}

/* Fills @r with copies of key and value (one allocation) */
static int row_make(struct refs_wrow *r, const u8 *key, u16 klen,
		    const u8 *val, u32 vlen, u16 flags, u32 size, bool inkey)
{
	u8 *b = refs_alloc((size_t)klen + vlen ? (size_t)klen + vlen : 1);

	if (!b)
		return -ENOMEM;
	if (klen)
		memcpy(b, key, klen);
	if (vlen)
		memcpy(b + klen, val, vlen);
	r->key = b;
	r->key_len = klen;
	r->val = b + klen;
	r->val_len = vlen;
	r->flags = flags;
	r->size = size;
	r->inkey = inkey;
	return 0;
}

/* Room for @extra more rows in @n->rows */
static int reserve(struct refs_wnode *n, u32 extra)
{
	struct refs_wrow *r;
	u32 need, cap;

	if (extra > REFS_WNODE_MAX_ROWS - n->nrows)
		return -ENOSPC;
	need = n->nrows + extra;
	if (need <= n->cap)
		return 0;
	cap = n->cap ? n->cap : 16;
	while (cap < need)
		cap *= 2;
	if (cap > REFS_WNODE_MAX_ROWS)
		cap = REFS_WNODE_MAX_ROWS;
	r = refs_alloc(sizeof(*r) * cap);
	if (!r)
		return -ENOMEM;
	if (n->nrows)
		memcpy(r, n->rows, sizeof(*r) * n->nrows);
	refs_free(n->rows);
	n->rows = r;
	n->cap = cap;
	return 0;
}

/**
 * refs_wnode_add() - insert a row at its place in key order
 * @n: the node, with a comparator
 * @key: the key; copied
 * @klen: its length
 * @val: the value; copied (of a keyed leaf row it starts with the key)
 * @vlen: its length
 * @flags: row flags: 0x1 (embedded; 0x8 on 1.x) in a leaf; in an inner node 0 or 0x2,
 *	which marks the last row, takes no part in the order and is appended
 *	behind the others
 *
 * The node does not refuse a row for lack of space (see
 * refs_wnode_fits()): a split counts the rows with the new one at its
 * place. A row bigger than a page alone is refused.
 *
 * Return: 0, -EEXIST for a key already in the node, -EINVAL for a bad row
 * (an inner row that is not a page reference, a second last row, a
 * keyed row whose value does not start with its key), -E2BIG for a row no
 * page holds, -EOPNOTSUPP for a compact row, -ENOSPC beyond
 * REFS_WNODE_MAX_ROWS rows, -ENOMEM, or the comparator's error.
 */
int refs_wnode_add(struct refs_wnode *n, const u8 *key, u16 klen,
		   const u8 *val, u32 vlen, u16 flags)
{
	struct refs_wrow r;
	bool found = false, inkey;
	u32 pos, size;
	int ret;

	ret = row_check(n, key, klen, val, vlen, flags, &size, &inkey);
	if (ret)
		return ret;
	if (n->level && (flags & REFS_ROW_FLAG_LAST)) {
		if (bound_rows(n) != n->nrows)
			return -EINVAL;
		pos = n->nrows;
	} else {
		ret = refs_wnode_search(n, key, klen, &pos, &found);
		if (ret)
			return ret;
		if (found)
			return -EEXIST;
	}
	ret = reserve(n, 1);
	if (!ret)
		ret = row_make(&r, key, klen, val, vlen, flags, size, inkey);
	if (ret)
		return ret;
	memmove(&n->rows[pos + 1], &n->rows[pos],
		sizeof(*n->rows) * (n->nrows - pos));
	n->rows[pos] = r;
	n->nrows++;
	n->used += size + REFS_WNODE_SLOT;
	return 0;
}

/**
 * refs_wnode_replace() - replace the value and flags of the row with a key
 * @n: the node, with a comparator
 * @key: the key of an existing row (an inner node's last row is not found
 *	by key)
 * @klen: its length
 * @val: the new value; copied
 * @vlen: its length
 * @flags: the new row flags, as for refs_wnode_add()
 *
 * The key stays as stored. The used bytes follow the new row size.
 *
 * Return: 0, -ENOENT when no row has the key, or an error as for
 * refs_wnode_add(), except that a last row cannot be made here (-EINVAL).
 */
int refs_wnode_replace(struct refs_wnode *n, const u8 *key, u16 klen,
		       const u8 *val, u32 vlen, u16 flags)
{
	struct refs_wrow r, *old;
	bool found, inkey;
	u32 pos, size;
	int ret;

	if ((klen && !key) || (flags & REFS_ROW_FLAG_LAST))
		return -EINVAL;
	ret = refs_wnode_search(n, key, klen, &pos, &found);
	if (ret)
		return ret;
	if (!found) {
		/* a bad row is reported before a missing one */
		ret = row_check(n, key, klen, val, vlen, flags, &size, &inkey);
		return ret ? ret : -ENOENT;
	}
	old = &n->rows[pos];
	/*
	 * the stored key stays: it may differ from @key in case only, and the
	 * row's form and size follow the stored key (the page builder reads
	 * that one)
	 */
	ret = row_check(n, old->key, old->key_len, val, vlen, flags, &size,
			&inkey);
	if (ret)
		return ret;
	ret = row_make(&r, old->key, old->key_len, val, vlen, flags, size,
		       inkey);
	if (ret)
		return ret;
	n->used = n->used - old->size + size;
	refs_free(old->key);
	*old = r;
	return 0;
}

/**
 * refs_wnode_remove_at() - drop the row at an index
 * @n: the node
 * @pos: the index; out of range does nothing
 *
 * Dropping an inner node's last row leaves the node without one: the
 * caller marks the new last row.
 */
void refs_wnode_remove_at(struct refs_wnode *n, u32 pos)
{
	if (pos >= n->nrows)
		return;
	n->used -= n->rows[pos].size + REFS_WNODE_SLOT;
	refs_free(n->rows[pos].key);
	memmove(&n->rows[pos], &n->rows[pos + 1],
		sizeof(*n->rows) * (n->nrows - pos - 1));
	n->nrows--;
}

/**
 * refs_wnode_remove() - drop the row with a key
 * @n: the node, with a comparator
 * @key: the key (an inner node's last row is not found by key)
 * @klen: its length
 *
 * Return: 0, -ENOENT when no row has the key, or the comparator's error.
 */
int refs_wnode_remove(struct refs_wnode *n, const u8 *key, u16 klen)
{
	bool found;
	u32 pos;
	int ret;

	ret = refs_wnode_search(n, key, klen, &pos, &found);
	if (ret)
		return ret;
	if (!found)
		return -ENOENT;
	refs_wnode_remove_at(n, pos);
	return 0;
}

/**
 * refs_wnode_add_child() - add the row of a child page to an inner node
 * @n: an inner node, with a comparator
 * @key: the separator: the largest key the child may hold, with the
 *	shortened form of F-BTREE-061 for names. On the last row: empty in a
 *	root and in the rightmost node of a level, otherwise the key the
 *	parent holds as the separator for this node (F-BTREE-046,
 *	F-BTREE-061)
 * @klen: its length
 * @ref: reference to the child page (F-BTREE-055)
 * @last: the row is the node's last one: flag 0x2 (F-BTREE-046), no key
 *	order, nothing may follow
 *
 * The value is the 0x30-byte page reference, on 1.x the 0x18-byte one.
 *
 * Return: 0, or an error as for refs_wnode_add() (-EINVAL for a leaf).
 */
int refs_wnode_add_child(struct refs_wnode *n, const u8 *key, u16 klen,
			 const struct refs_pageref *ref, bool last)
{
	u8 val[REFS_REF_ROW_SIZE];
	int ret;

	if (!n->level || !ref)
		return -EINVAL;
	if (refs_wver_rf1x(refs_wver_key(n->v)))
		ret = refs_pageref_put_v1x(val, ref);
	else
		ret = refs_pageref_put(val, sizeof(val), ref);
	if (ret)
		return ret;
	return refs_wnode_add(n, key, klen, val,
			      refs_wpage_ref_size(refs_wver_key(n->v)),
			      last ? REFS_ROW_FLAG_LAST : 0);
}

/**
 * refs_wnode_new_size() - the size a row would have in this node
 * @n: the node
 * @key: the key
 * @klen: its length
 * @val: the value
 * @vlen: its length
 * @flags: row flags, as for refs_wnode_add()
 * @size: set to the row size in the row area, in the row's own form
 *	(refs_wnode_row_size(), or the smaller name row of a record whose
 *	value lies inside its key, F-BTREE-067)
 *
 * The checks of refs_wnode_add() on the row itself, without adding it, so
 * that a split can be worked out before the node changes.
 *
 * Return: 0, -EINVAL for a bad row, -E2BIG for a row no page holds,
 * -EOPNOTSUPP for a compact row.
 */
int refs_wnode_new_size(const struct refs_wnode *n, const u8 *key, u16 klen,
			const u8 *val, u32 vlen, u16 flags, u32 *size)
{
	bool inkey;

	return row_check(n, key, klen, val, vlen, flags, size, &inkey);
}

/**
 * refs_wnode_move_rows() - move the tail of a node to the end of another
 * @dst: the node that gets the rows; the same level as @src; its rows must
 *	all sort below the moved ones (not checked)
 * @src: the node the rows leave
 * @from: index of the first row to move; the rows from there to the end
 *	go, with their buffers (no copy of keys or values)
 *
 * Splits a node (@dst empty) and merges two (@from 0, @dst the left
 * node). An inner node's last row (flag 0x2) moves with the tail; @dst
 * must not have one.
 *
 * Return: 0, -EINVAL when the levels differ, @from is above the row count
 * or @dst already ends in a last row and @src's tail has one, -ENOSPC
 * beyond REFS_WNODE_MAX_ROWS, or -ENOMEM (nothing moved).
 */
int refs_wnode_move_rows(struct refs_wnode *dst, struct refs_wnode *src,
			 u32 from)
{
	u32 cnt, i, bytes = 0;
	int ret;

	if (!dst || !src || dst->level != src->level || from > src->nrows)
		return -EINVAL;
	cnt = src->nrows - from;
	if (dst->level && cnt && dst->nrows &&
	    (dst->rows[dst->nrows - 1].flags & REFS_ROW_FLAG_LAST))
		return -EINVAL;
	ret = reserve(dst, cnt);
	if (ret)
		return ret;
	for (i = from; i < src->nrows; i++)
		bytes += src->rows[i].size + REFS_WNODE_SLOT;
	if (cnt)
		memcpy(&dst->rows[dst->nrows], &src->rows[from],
		       sizeof(*src->rows) * cnt);
	dst->nrows += cnt;
	dst->used += bytes;
	src->nrows = from;
	src->used -= bytes;
	return 0;
}

/**
 * refs_wnode_mark_last() - make the last row of an inner node its 0x2 row
 * @n: an inner node whose last row is not marked
 *
 * Used when a split makes a row the end of its node: the row keeps its
 * key (which is then the separator above the node, F-BTREE-061).
 *
 * Return: 0, or -EINVAL for a leaf, an empty node or a node that has its
 * last row marked.
 */
int refs_wnode_mark_last(struct refs_wnode *n)
{
	struct refs_wrow *r;

	if (!n->level || !n->nrows)
		return -EINVAL;
	r = &n->rows[n->nrows - 1];
	if (r->flags & REFS_ROW_FLAG_LAST)
		return -EINVAL;
	r->flags |= REFS_ROW_FLAG_LAST;
	return 0;
}

/**
 * refs_wnode_args() - the page builder's arguments for a node
 * @n: the node
 * @a: cleared, then filled with the geometry, table, schema, level, root
 *	counters as loaded, table-specific area, comparator and key index
 *	form (@n->delta, @n->base) of the node;
 *	the caller still sets @a->volsig, @a->clock, @a->lcns and, on a root,
 *	the counters it keeps
 */
void refs_wnode_args(const struct refs_wnode *n, struct refs_wpage_args *a)
{
	memset(a, 0, sizeof(*a));
	a->v = n->v;
	a->table_id = n->table_id;
	a->schema = n->schema;
	a->level = n->level;
	a->root = n->root;
	a->cmp = n->cmp;
	a->cmp_ctx = n->cmp_ctx;
	a->delta_keys = n->delta;
	a->base_key = n->delta ? n->base : 0;
	if (n->root) {
		a->vol_value = n->vol_value;
		a->root16 = n->root16;
		a->pages_below = n->pages_below;
		a->tree_rows = n->tree_rows;
		a->tsa = n->tsa;
		a->tsa_len = n->tsa_len;
		a->root_flags = n->root_flags;
		a->own = n->own;
	}
}

/**
 * refs_wnode_emit() - hand the rows of a node to the page builder
 * @n: the node
 * @pg: a page from refs_wpage_init() with the node's arguments
 *
 * Adds the rows in order; the caller seals the page.
 *
 * Return: 0, -ENOSPC when the rows do not fit (the node is overfull: split
 * it), or the page builder's error.
 */
int refs_wnode_emit(const struct refs_wnode *n, struct refs_wpage *pg)
{
	u32 i;
	int ret;

	for (i = 0; i < n->nrows; i++) {
		const struct refs_wrow *r = &n->rows[i];
		struct refs_row row = { .key = r->key, .key_len = r->key_len,
					.val = r->val, .val_len = r->val_len,
					.flags = r->flags };

		ret = r->inkey ? refs_wpage_add_row_inkey(pg, &row) :
				 refs_wpage_add_row(pg, &row);
		if (ret)
			return ret;
	}
	return 0;
}

/* The walk over the row area counts the dead rows (F-BTREE-048) */
static void count_dead(struct refs_wnode *n, const struct refs_page *pg)
{
	const u8 *h = pg->data + pg->ihdr;
	u32 off = refs_le32(h + REFS_IHDR_ROWS_START_OFF);
	u32 end = refs_le32(h + REFS_IHDR_ROWS_END_OFF);

	if (end > pg->size - pg->ihdr)
		return;
	while (off + REFS_ROW_HDR_SIZE <= end) {
		u32 size = refs_le32(h + off + REFS_ROW_SIZE_OFF);

		/* a compact row: its length at +0x0A, padded to 8 */
		if (refs_le16(h + off + REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_COMPACT)
			size = (refs_le16(h + off + REFS_CROW_LEN_OFF) + 7) & ~7U;

		if (size < REFS_ROW_HDR_SIZE || size % 8 || size > end - off)
			return;
		if (refs_le16(h + off + REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_DEAD) {
			n->dead_rows++;
			n->dead_bytes += size;
		}
		off += size;
	}
}

/*
 * A loaded page must be in order: an inner node has its 0x2 row last and
 * only there, and the keys of the other rows ascend (F-BTREE-046,
 * F-BTREE-062); the page parser checks the layout, not the order
 */
static int load_check(const struct refs_wnode *n, u32 i, u32 total)
{
	bool last = i == total - 1;
	int c, ret;

	if (n->level &&
	    !!(n->rows[i].flags & REFS_ROW_FLAG_LAST) != last)
		return -REFS_EFSCORRUPTED;
	if (!n->cmp || !i || (n->level && last))
		return 0;
	ret = n->cmp(n->cmp_ctx, n->rows[i - 1].key, n->rows[i - 1].key_len,
		     n->rows[i].key, n->rows[i].key_len, &c);
	if (ret)
		return ret;
	return c < 0 ? 0 : -REFS_EFSCORRUPTED;
}

/*
 * What refs_wnode_load() takes from a 1.x root besides the rows: index root
 * +0x08, the end of the key index, which must be the fixed one of the kind,
 * and the second index root behind it (F-V1X-049, F-V1X-051)
 */
static int load_root_v1x(struct refs_wnode *n, const struct refs_page *pg,
			 const u8 *ir)
{
	const struct refs_wpage_form_v1x *f = refs_wpage_form_v1x(n->schema);
	const u8 *h = pg->data + pg->ihdr;
	u32 end = pg->ihdr + f->kidx_end, i;
	u32 flags = refs_le32(ir + REFS_WNODE_ROOTFL_OFF);

	/* a root in a page of a record's table, or a page's in a record */
	if (!pg->borrowed != !f->emb_len ||
	    (f->emb_len && pg->size != f->emb_len) ||
	    refs_le32(h + REFS_V1X_IHDR_KIDX_END_OFF) != f->kidx_end)
		return -EOPNOTSUPP;
	if (flags & 1) {
		if (f->own == REFS_WPAGE_OWN_ALWAYS)
			return -EOPNOTSUPP;
		/* a directory's record: nothing behind the key index */
		for (i = end; i < pg->size; i++)
			if (pg->data[i])
				return -EOPNOTSUPP;
		if (n->own)
			refs_wnode_no_own(n);
		n->root_flags = flags;
		return 0;
	}
	if (f->own == REFS_WPAGE_OWN_NONE)
		return -EOPNOTSUPP;
	n->root_flags = flags;
	refs_w1x_own_release(n->own);
	return refs_w1x_own_decode(n->own, pg->data + end, pg->size - end,
				   n->v->v1x_blocks, f->emb_len && !pg->level);
}

/**
 * refs_wnode_load() - read a page into a node
 * @n: the node; its contents are overwritten
 * @v: geometry of the volume; it must outlive the node
 * @pg: a page checked by the reader (refs_page_read() or
 *	refs_page_parse())
 * @schema: schema ID of the table, for a page that is not the root (only
 *	the index root names it); ignored on a root page
 * @cmp: key order of the table
 * @cmp_ctx: passed to @cmp
 *
 * The live rows (those the key index names, in key index order) are
 * copied; dead rows are counted in @n->dead_rows and @n->dead_bytes and
 * dropped (F-WR-073). A root's table-specific area, volume value and
 * counters are kept; the node flags of the page are not (a node that is
 * written again comes out plain: node flag 0x08 clear, base key 0,
 * F-WR-077, unless the writer sets @n->delta). Release with
 * refs_wnode_release().
 *
 * An embedded root (refs_node_embedded(), the index root at the start of a
 * row value, F-REC-002) loads the same way; its node's space is the
 * value's own room behind the index header, not a page's (F-WR-095).
 *
 * A 1.x root keeps index root +0x08 and the table's clusters as well
 * (@n->own, F-V1X-051), and its space ends where the key index does.
 *
 * Return: 0, -EOPNOTSUPP for a compact row outside a stream
 * table's leaf, a root whose fixed area is not 0x28 bytes, a 1.x root whose
 * key index does not end where that of its kind does,
 * -REFS_EFSCORRUPTED for a keyed row whose value does not start with its
 * key or rows out of order, -ENOMEM, or an error of
 * refs_wnode_init() or refs_wnode_add().
 */
int refs_wnode_load(struct refs_wnode *n, const struct refs_vbr *v,
		    const struct refs_page *pg, u32 schema, refs_key_cmp cmp,
		    const void *cmp_ctx)
{
	const u8 *ir = NULL;
	u32 tsa_len = 0, i;
	u32 sch = schema, ihsize;
	int ret;

	if (!n || !pg || !pg->data)
		return -EINVAL;
	if (pg->borrowed && !pg->root)
		return -EOPNOTSUPP;
	/* a page of the other major version */
	if (!v)
		return -EINVAL;
	if (pg->v1x != v->v1x)
		return -EOPNOTSUPP;
	if (pg->root) {
		/* an embedded root is the index root at the value's start */
		u32 head = pg->borrowed ? 0 :
			   pg->v1x ? REFS_V1X_HDR_SIZE : REFS_HDR_SIZE;

		ir = pg->data + head;
		if (refs_le16(ir + REFS_IROOT_FIXED_SIZE_OFF) !=
		    REFS_IROOT_MIN_FIXED ||
		    pg->ihdr < head + REFS_IROOT_MIN_FIXED)
			return -EOPNOTSUPP;
		tsa_len = pg->ihdr - head - REFS_IROOT_MIN_FIXED;
		sch = pg->schema;
	}
	ret = refs_wnode_init(n, v, pg->table_id, sch, pg->level, pg->root,
			      ir ? ir + REFS_IROOT_MIN_FIXED : NULL, tsa_len,
			      cmp, cmp_ctx);
	if (ret)
		return ret;
	ihsize = refs_wpage_ihdr_size(refs_wver_key(v));
	if (pg->v1x && pg->root) {
		ret = load_root_v1x(n, pg, ir);
		if (ret)
			goto fail;
	} else if (pg->borrowed) {
		/* the room of the value as it is; the tree writer may widen it */
		if (pg->size < pg->ihdr + ihsize) {
			ret = -REFS_EFSCORRUPTED;
			goto fail;
		}
		n->space = pg->size - pg->ihdr;
	} else if (n->page_size != pg->size) {
		ret = -EINVAL;
		goto fail;
	}
	if (pg->root) {
		n->vol_value = refs_le16(ir + REFS_WNODE_VOLVAL_OFF);
		n->root16 = refs_le16(ir + REFS_WNODE_ROOT16_OFF);
		n->pages_below = pg->pages_below;
		n->tree_rows = pg->tree_rows;
	}
	for (i = 0; i < pg->nrows; i++) {
		struct refs_row row;
		struct refs_wrow r;
		u32 size;
		bool inkey;

		refs_page_row(pg, i, &row);
		if (n->keyed && (row.val_len < row.key_len ||
				 (row.key_len &&
				  memcmp(row.key, row.val, row.key_len)))) {
			ret = -REFS_EFSCORRUPTED;
			goto fail;
		}
		/* in key index order, so the rows are appended as they come */
		ret = row_check(n, row.key, row.key_len, row.val, row.val_len,
				row.flags, &size, &inkey);
		if (!ret)
			ret = reserve(n, 1);
		if (!ret)
			ret = row_make(&r, row.key, row.key_len, row.val,
				       row.val_len, row.flags, size, inkey);
		if (ret)
			goto fail;
		n->rows[n->nrows++] = r;
		n->used += size + REFS_WNODE_SLOT;
		ret = load_check(n, i, pg->nrows);
		if (ret)
			goto fail;
	}
	count_dead(n, pg);
	return 0;
fail:
	refs_wnode_release(n);
	return ret;
}

/**
 * refs_wnode_keep_form() - take a page's key index form for its copy
 * @n: the node loaded from @pg (refs_wnode_load()), its keys unchanged
 * @pg: the page
 *
 * A page that is only copied (another place or table ID, the same rows)
 * keeps delta keys and their base (node flag 0x08, F-BTREE-034,
 * F-BTREE-060) instead of coming out plain.
 */
void refs_wnode_keep_form(struct refs_wnode *n, const struct refs_page *pg)
{
	n->delta = pg->node_flags & REFS_NODE_DELTA;
	n->base = n->delta ? refs_le64(pg->data + pg->ihdr +
				       REFS_IHDR_BASE_KEY_OFF) : 0;
}
