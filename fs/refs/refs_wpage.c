// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpage.c - the B+ tree page builder (spec 030 block C). The layout
 * constants are the ones refs_page.c reads with; a page built here is read
 * back by refs_page_parse() and refs_page_read() in the tests.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Writer choices, not format facts (the facts leave these open, the builder
 * picks one value; change them here only with a fact that says otherwise):
 *  - REFS_WPAGE_MAX_TSA, the largest table-specific area, and tsa_len a
 *    multiple of 8 (the sizes seen are 64, 72, 192 and 512 bytes, F-BTREE-025);
 *  - a row of a table that keeps key and value apart has the key at offset
 *    0x10 and the value at the next multiple of 8 behind the key;
 *  - no row starts above offset 0xFFFF, the most a key index entry holds;
 *  - a leaf row of a keyed table (F-BTREE-066) is refused unless its value
 *    starts with its key, so the key is stored once;
 *  - free space is zeros (Windows leaves old bytes there, F-WR-023);
 *  - the pass count (header +0x18) is written as 0 (F-BTREE-006);
 *  - compact rows (F-BTREE-049) go only into the leaves of stream tables
 *    (F-BTREE-054, schemas F-REC-005); a compact row takes its length
 *    rounded up to 8 in the row area and the next row starts there
 *    (F-BTREE-069, V), so a checksummed row of 0x18 + 4 x n bytes
 *    (F-FEAT-025) with n odd is followed by 4 bytes of padding, written
 *    as zeros (F-BTREE-069: a writer writes zeros);
 *  - dead rows are never written.
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wpage.h"
#include "refs_wver.h"

/* Index root: root selector and root flags (F-BTREE-018, F-BTREE-019) */
#define REFS_IROOT_SELECTOR_OFF		0x06
#define REFS_IROOT_FLAGS_OFF		0x08
#define REFS_IROOT_SCHEMA2_OFF		0x10
#define REFS_IROOT_VOLVAL_OFF		0x14
#define REFS_IROOT_ROOT16_OFF		0x16	/* F-BTREE-065 */
/*
 * Root selector (F-BTREE-018): 1 for schemas below 0xE000, the schema ID
 * itself (0xE010) for the allocators, 0 for the other 0xE0xx ones
 */
#define REFS_SCHEMA_SYSTEM_MIN		0xE000
#define REFS_SCHEMA_ALLOCATOR		0xE010
/* Value at index root +0x14 on every root of our volumes (F-BTREE-022) */
#define REFS_IROOT_VOLVAL_DEFAULT	2
/* Index header: header fields of F-BTREE-026 to F-BTREE-036 */
#define REFS_IHDR_FREE_OFF		0x08
/* Node flag 0x04 (F-BTREE-060, F-WR-077) */
#define REFS_NODE_PROP2			0x04
/* Pass count field of the page header (F-BTREE-006) */
#define REFS_HDR_PASS_OFF		0x18
/*
 * Plain key index entry: the high 16 bits are 0xFFFF on every node without
 * flag 0x08 (F-BTREE-038, F-WR-077)
 */
#define REFS_KIDX_PLAIN_HIGH		0xFFFF0000U
/* Name rows of records: the value is the key less its first 8 bytes */
#define REFS_WPAGE_INKEY_SKIP		8U
/* The key index holds 16-bit row offsets (F-BTREE-038) */
#define REFS_KIDX_MAX_OFF		0xFFFF

static u32 align8(u32 v)
{
	return (v + 7) & ~7U;
}

/**
 * refs_wpage_table_real() - is a table addressed with real LCNs
 * @table_id: table ID (F-BTREE-008)
 *
 * The container table and its second copy (tables 0x0B and 0x0C) and the
 * small allocator (table 0x22) hold real LCNs in their page headers and
 * references; every other table holds virtual ones (F-CKPT-041, F-CKPT-042).
 *
 * Return: true for a real-addressed table.
 */
bool refs_wpage_table_real(u64 table_id)
{
	return table_id == REFS_TID_CONTAINER || table_id == REFS_TID_CONTAINER2 ||
	       table_id == 0x22;
}

/**
 * refs_wpage_schema_flags() - node flags a table's schema asks for
 * @schema: schema ID of the table
 *
 * Node flag 0x04 is set on every node of a table whose schema has property
 * bit 0x2: the schemas 0x120, 0x1A0, 0x200, 0xE010, 0xE080 and 0xE0B0, on
 * 3.4, 3.7 and 3.14 alike (F-WR-077). Node flag 0x08 (delta keys) comes
 * only from refs_wpage_args.delta_keys (F-WR-112, F-WR-118).
 *
 * Return: 0 or 0x04.
 */
u8 refs_wpage_schema_flags(u32 schema)
{
	switch (schema) {
	case 0x120:
	case 0x1A0:
	case 0x200:
	case 0xE010:
	case 0xE080:
	case 0xE0B0:
		return REFS_NODE_PROP2;
	}
	return 0;
}

/**
 * refs_wpage_schema_keyed() - do the rows of a schema hold their key in the
 *	value
 * @schema: schema ID of the table
 *
 * The rows of the allocator tables (0xE010), the parent-child table
 * (0xE040), the block reference counts (0xE0B0), the container table
 * (0xE0C0) and the integrity state (0xE080) start their value with the key
 * again: the value offset is the key offset, the key being the first bytes
 * of the value (F-BTREE-066). Inner rows hold a page reference as every
 * table does.
 *
 * Return: true for these schemas.
 */
bool refs_wpage_schema_keyed(u32 schema)
{
	return schema == 0xE010 || schema == 0xE040 || schema == 0xE080 ||
	       schema == 0xE0B0 || schema == 0xE0C0;
}

/**
 * refs_wpage_row_size() - size of a row in the row area
 * @key_len: key length
 * @val_len: value length
 *
 * Header, key, value at the next multiple of 8, the whole row a multiple of
 * 8 (F-BTREE-039). The row also takes a 4-byte key index entry.
 *
 * Return: the size, saturated at 0x7fffffff for a size no page holds.
 */
u32 refs_wpage_row_size(u16 key_len, u32 val_len)
{
	u64 size = (u64)align8(REFS_ROW_HDR_SIZE + key_len) + val_len;

	size = (size + 7) & ~7ULL;
	return size > 0x7fffffff ? 0x7fffffff : (u32)size;
}

/**
 * refs_wpage_keyed_row_size() - size of a row whose value holds the key
 * @val_len: value length, key included
 *
 * Header, then the value from the key offset on (refs_wpage_schema_keyed()).
 *
 * Return: the size, saturated at 0x7fffffff.
 */
u32 refs_wpage_keyed_row_size(u32 val_len)
{
	u64 size = ((u64)REFS_ROW_HDR_SIZE + val_len + 7) & ~7ULL;

	return size > 0x7fffffff ? 0x7fffffff : (u32)size;
}

/**
 * refs_wpage_init() - start a page
 * @pg: the page to set up; its contents are overwritten
 * @a: what the page is (see struct refs_wpage_args)
 *
 * The leaf rows of the tables of refs_wpage_schema_keyed() are written in
 * their own form. Allocates the zeroed page buffer and writes the page header (F-BTREE-001
 * to F-BTREE-008) and, for a root page, the index root with the table's
 * schema, the counters and the table-specific area (F-BTREE-016 to
 * F-BTREE-025). The pass count at +0x18 is written as 0 (F-BTREE-006).
 * Release with refs_wpage_free().
 *
 * Return: 0, -EINVAL for a bad argument, -EOPNOTSUPP for a volume that is
 * not 3.1 to 3.4, 3.7 or 3.14 with CRC-64 metadata checksums, or -ENOMEM.
 */
/*
 * 3.1 and 3.2 write 3.4's page headers, node flags and row flags: the
 * global and volume information tables (F-V31-002, F-V32-001, V; spec 048)
 * and the directory tables and the records' leaf pages alike (F-WR-087
 * byte map of the leaf page, V; spec 046).
 */
int refs_wpage_init(struct refs_wpage *pg, const struct refs_wpage_args *a)
{
	const struct refs_vbr *v;
	u32 i, ptr;
	u8 *d, *ir;
	int ret;

	if (!pg)
		return -EINVAL;
	/* a failed init leaves a page refs_wpage_free() can take */
	memset(pg, 0, sizeof(*pg));
	if (!a || !a->v || !a->lcns)
		return -EINVAL;
	v = a->v;
	if (v->v1x || !refs_wver_rf_built(v->minor))
		return -EOPNOTSUPP;
	ret = refs_wr_vbr_csum_check(v);
	if (ret)
		return ret;
	/* 16 KiB of four clusters at 4 KiB, one cluster of 64 KiB (F-BTREE-010) */
	if (!((v->cluster_size == 4096 && v->clusters_per_page == 4 &&
	       v->page_size == 16384) ||
	      (v->cluster_size == 65536 && v->clusters_per_page == 1 &&
	       v->page_size == 65536)))
		return -EINVAL;
	if (a->level > REFS_WPAGE_MAX_LEVEL)
		return -EINVAL;
	if (a->tsa_len % 8 || a->tsa_len > REFS_WPAGE_MAX_TSA ||
	    (a->tsa && !a->tsa_len))
		return -EINVAL;
	if (!a->root && (a->tsa_len || a->pages_below || a->tree_rows ||
			 a->vol_value))
		return -EINVAL;
	/* the index header must lie behind the fixed part (F-BTREE-016) */
	if (a->root && !a->tsa_len)
		return -EINVAL;
	pg->real_addr = refs_wpage_table_real(a->table_id);
	for (i = 0; i < v->clusters_per_page; i++) {
		if (pg->real_addr && a->lcns[i] >= v->clusters)
			return -EINVAL;
		pg->self[i] = a->lcns[i];
	}

	pg->size = v->page_size;
	pg->nclusters = v->clusters_per_page;
	pg->table_id = a->table_id;
	pg->level = a->level;
	pg->root = a->root;
	pg->minor = v->minor;
	pg->keyed = !a->level && refs_wpage_schema_keyed(a->schema);
	/*
	 * compact rows: leaves of stream tables only (F-BTREE-054, F-REC-005;
	 * 0x120 on 3.1 and 3.2, F-V31-012, F-WR-087)
	 */
	pg->compact_ok = !a->level &&
			 (a->schema == 0x1A0 || a->schema == 0x200 ||
			  a->schema == 0x120);
	pg->clock = a->clock;
	pg->cmp = a->cmp;
	pg->cmp_ctx = a->cmp_ctx;
	pg->node_flags = (a->root ? REFS_NODE_ROOT : 0) |
			 (a->level ? REFS_NODE_INNER : 0) |
			 refs_wpage_schema_flags(a->schema);
	if (a->delta_keys) {
		pg->delta = true;
		pg->base_key = a->base_key;
		pg->node_flags |= REFS_NODE_DELTA;
	} else if (a->base_key) {
		return -EINVAL;
	}

	ptr = a->root ? REFS_IROOT_MIN_FIXED + a->tsa_len :
			REFS_PAGE_NONROOT_IHDR_PTR;
	pg->ihdr = REFS_PAGE_IHDR_PTR_OFF + ptr;
	pg->rows_end = REFS_IHDR_SIZE;

	d = refs_zalloc(pg->size);
	if (!d)
		return -ENOMEM;
	pg->data = d;
	memcpy(d + REFS_HDR_SIG_OFF, REFS_SIG_PAGE, REFS_SIG_LEN);
	refs_put_le32(d + REFS_HDR_VERSION_OFF, REFS_HDR_VERSION);
	refs_put_le32(d + REFS_HDR_VOLSIG_OFF, a->volsig);
	refs_put_le64(d + REFS_HDR_CLOCK_OFF, a->clock);
	for (i = 0; i < pg->nclusters; i++)
		refs_put_le64(d + REFS_HDR_SELF_LCN_OFF + 8 * i, pg->self[i]);
	refs_put_le64(d + REFS_HDR_TABLE_LO_OFF, a->table_id);
	refs_put_le32(d + REFS_PAGE_IHDR_PTR_OFF, ptr);

	if (a->root) {
		ir = d + REFS_HDR_SIZE;
		refs_put_le32(ir + REFS_IROOT_IHDR_OFF, ptr);
		refs_put_le16(ir + REFS_IROOT_FIXED_SIZE_OFF,
			      REFS_IROOT_MIN_FIXED);
		refs_put_le16(ir + REFS_IROOT_SELECTOR_OFF,
			      a->schema == REFS_SCHEMA_ALLOCATOR ?
			      REFS_SCHEMA_ALLOCATOR :
			      a->schema < REFS_SCHEMA_SYSTEM_MIN ? 1 : 0);
		refs_put_le16(ir + REFS_IROOT_FLAGS_OFF, 1);
		refs_put_le32(ir + REFS_IROOT_SCHEMA_OFF, a->schema);
		refs_put_le32(ir + REFS_IROOT_SCHEMA2_OFF, a->schema);
		refs_put_le16(ir + REFS_IROOT_VOLVAL_OFF,
			      a->vol_value ? a->vol_value :
			      REFS_IROOT_VOLVAL_DEFAULT);
		refs_put_le16(ir + REFS_IROOT_ROOT16_OFF, a->root16);
		refs_put_le64(ir + REFS_IROOT_PAGES_BELOW_OFF, a->pages_below);
		refs_put_le64(ir + REFS_IROOT_ROW_COUNT_OFF, a->tree_rows);
		if (a->tsa)
			memcpy(ir + REFS_IROOT_MIN_FIXED, a->tsa, a->tsa_len);
	}
	return 0;
}

/**
 * refs_wpage_room() - the largest row refs_wpage_add_row() still accepts
 * @pg: the page
 *
 * The free bytes between the row area and the key index, less the key index
 * entry the next row takes.
 *
 * Return: the largest row size in bytes (as refs_wpage_row_size() gives),
 * 0 when no row fits.
 */
u32 refs_wpage_room(const struct refs_wpage *pg)
{
	u64 space, used;

	if (!pg || !pg->data || pg->sealed)
		return 0;
	space = pg->size - pg->ihdr;
	used = (u64)pg->rows_end + 4ULL * (pg->nrows + 1);
	return space > used ? (u32)(space - used) : 0;
}

/*
 * The key of the row at @off (from the index header); the row was built
 * here, so its fields are in bounds
 */
static const u8 *row_key(const struct refs_wpage *pg, u32 off, u16 *len)
{
	const u8 *r = pg->data + pg->ihdr + off;

	if (refs_le16(r + REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_COMPACT) {
		*len = REFS_CROW_KEY_LEN;
		return r + REFS_CROW_KEY_OFF;
	}
	*len = refs_le16(r + REFS_ROW_KEY_LEN_OFF);
	return r + refs_le16(r + REFS_ROW_KEY_OFF_OFF);
}

/*
 * A compact row (F-BTREE-049): the value is the whole row, its length at
 * +0x0A, its 12-byte key at +0x0C; flags as the row carries them, none of
 * the driver's reject mask (F-BTREE-054)
 */
static int add_compact(struct refs_wpage *pg, const struct refs_row *row)
{
	u32 rsize;
	u8 *r;
	int res, ret;

	if (!pg->compact_ok)
		return -EOPNOTSUPP;
	if ((row->flags & REFS_CROW_REJECT) || row->val_len < REFS_CROW_MIN ||
	    row->val_len > 0xFFFF ||
	    refs_le16(row->val + REFS_ROW_FLAGS_OFF) != row->flags ||
	    refs_le16(row->val + REFS_CROW_LEN_OFF) != row->val_len ||
	    row->key_len != REFS_CROW_KEY_LEN ||
	    memcmp(row->key, row->val + REFS_CROW_KEY_OFF, REFS_CROW_KEY_LEN))
		return -EINVAL;
	if (pg->rows_end > REFS_KIDX_MAX_OFF)
		return -EINVAL;
	rsize = align8(row->val_len);
	if (rsize > refs_wpage_room(pg))
		return -ENOSPC;
	if (pg->cmp && pg->prev_row) {
		u16 plen;
		const u8 *pkey = row_key(pg, pg->prev_row, &plen);

		ret = pg->cmp(pg->cmp_ctx, pkey, plen, row->key, row->key_len,
			      &res);
		if (ret)
			return ret;
		if (res == 0)
			return -EEXIST;
		if (res > 0)
			return -EINVAL;
	}
	r = pg->data + pg->ihdr + pg->rows_end;
	memset(r, 0, rsize);
	memcpy(r, row->val, row->val_len);
	pg->prev_row = pg->rows_end;
	pg->rows_end += rsize;
	pg->nrows++;
	return 0;
}

static int add_row(struct refs_wpage *pg, const struct refs_row *row,
		   bool inkey)
{
	struct refs_pageref ref;
	bool inner, last;
	u32 voff, rsize;
	u8 *r;
	int res, ret;

	if (!pg || !pg->data || !row || pg->sealed)
		return -EINVAL;
	if ((row->key_len && !row->key) || (row->val_len && !row->val))
		return -EINVAL;
	if (row->flags & REFS_ROW_FLAG_COMPACT)
		return inkey ? -EINVAL : add_compact(pg, row);
	inner = pg->level > 0;
	last = row->flags & REFS_ROW_FLAG_LAST;
	if (inner) {
		if ((row->flags & ~REFS_ROW_FLAG_LAST) ||
		    row->val_len != REFS_REF_ROW_SIZE)
			return -EINVAL;
		/*
		 * a page reference with digest offset 8 and the volume's
		 * checksum type (F-BTREE-055, F-BTREE-062)
		 */
		if (refs_pageref_parse(row->val, row->val_len, REFS_REF_ROW_SIZE,
				       pg->nclusters, &ref) ||
		    ref.csum_type != refs_wr_page_csum_type())
			return -EINVAL;
		/* nothing follows the last row */
		if (pg->prev_row &&
		    (refs_le16(pg->data + pg->ihdr + pg->prev_row +
			       REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_LAST))
			return -EINVAL;
	} else {
		if ((row->flags & ~REFS_ROW_FLAG_EMBEDDED) ||
		    ((row->flags & REFS_ROW_FLAG_EMBEDDED) &&
		     refs_wver_rf34(pg->minor)))
			return -EINVAL;
		/* an embedded root: a multiple of 8, at least 0x28 (F-BTREE-062) */
		if ((row->flags & REFS_ROW_FLAG_EMBEDDED) &&
		    (row->val_len % 8 || row->val_len < REFS_IROOT_MIN_FIXED))
			return -EINVAL;
	}
	if (inkey) {
		/*
		 * the name row of a record (F-BTREE-067): the value is the
		 * key without its first 8 bytes and lies inside the key
		 */
		if (inner || pg->keyed || row->flags || pg->minor < 7 ||
		    row->key_len <= REFS_WPAGE_INKEY_SKIP ||
		    row->val_len != row->key_len - REFS_WPAGE_INKEY_SKIP ||
		    memcmp(row->key + REFS_WPAGE_INKEY_SKIP, row->val,
			   row->val_len))
			return -EINVAL;
		voff = REFS_ROW_HDR_SIZE + REFS_WPAGE_INKEY_SKIP;
		rsize = align8(REFS_ROW_HDR_SIZE + row->key_len);
	} else if (pg->keyed) {
		/* the key is the start of the value */
		if (row->val_len < row->key_len ||
		    (row->key_len && memcmp(row->key, row->val, row->key_len)))
			return -EINVAL;
		voff = REFS_ROW_HDR_SIZE;
		rsize = refs_wpage_keyed_row_size(row->val_len);
	} else {
		voff = align8(REFS_ROW_HDR_SIZE + row->key_len);
		rsize = refs_wpage_row_size(row->key_len, row->val_len);
	}
	if (voff > 0xFFFF || pg->rows_end > REFS_KIDX_MAX_OFF)
		return -EINVAL;
	if (rsize > refs_wpage_room(pg))
		return -ENOSPC;

	if (pg->cmp && pg->prev_row && !last) {
		u16 plen;
		const u8 *pkey = row_key(pg, pg->prev_row, &plen);

		ret = pg->cmp(pg->cmp_ctx, pkey, plen, row->key, row->key_len,
			      &res);
		if (ret)
			return ret;
		if (res == 0)
			return -EEXIST;
		if (res > 0)
			return -EINVAL;
	}

	r = pg->data + pg->ihdr + pg->rows_end;
	refs_put_le32(r + REFS_ROW_SIZE_OFF, rsize);
	refs_put_le16(r + REFS_ROW_KEY_OFF_OFF, REFS_ROW_HDR_SIZE);
	refs_put_le16(r + REFS_ROW_KEY_LEN_OFF, row->key_len);
	refs_put_le16(r + REFS_ROW_FLAGS_OFF, row->flags);
	refs_put_le16(r + REFS_ROW_VAL_OFF_OFF, voff);
	refs_put_le32(r + REFS_ROW_VAL_LEN_OFF, row->val_len);
	if (row->key_len && !pg->keyed)
		memcpy(r + REFS_ROW_HDR_SIZE, row->key, row->key_len);
	if (row->val_len)
		memcpy(r + voff, row->val, row->val_len);
	pg->prev_row = pg->rows_end;
	pg->rows_end += rsize;
	pg->nrows++;
	return 0;
}

/**
 * refs_wpage_add_row() - append a row to a page
 * @pg: the page, from refs_wpage_init()
 * @row: key, value and flags; rows must come in key order
 *
 * The row goes at the end of the row area. In a leaf only the embedded flag
 * (0x0001) is accepted (not on 3.4, F-BTREE-047), with a value that is a
 * multiple of 8 and at least 0x28 bytes (F-BTREE-062); in an inner node the
 * value is a 0x30-byte page reference with digest offset 8 and the volume's
 * checksum type (F-BTREE-055, F-BTREE-062) and the last row, and only it,
 * has flag 0x0002 (F-BTREE-046, F-BTREE-062); its key is not
 * compared. A compact row (flag 0x40) goes only into a leaf of a stream
 * table, its value the whole row (F-BTREE-049). Dead rows are not written. On a page of a
 * table whose rows hold the key in the value (refs_wpage_schema_keyed()) the
 * value must start with the key, which is then stored once.
 *
 * Return: 0, -ENOSPC when the row does not fit (the caller splits),
 * -EEXIST for a key equal to the previous one, -EINVAL for a bad row, a key
 * out of order or a page that is sealed, -EOPNOTSUPP for a compact row
 * outside a stream table's leaf, or the error of the key comparison.
 */
int refs_wpage_add_row(struct refs_wpage *pg, const struct refs_row *row)
{
	return add_row(pg, row, false);
}

/**
 * refs_wpage_add_row_inkey() - append a name row of a record in its own form
 * @pg: the page, from refs_wpage_init(), a leaf of a table that keeps key and
 *	value apart, on 3.7 or 3.14
 * @row: key, value and flags 0; the value must be the key without its first
 *	8 bytes
 *
 * The row Windows writes for the name attribute (0x39) of a file or
 * directory record: key at 0x10, value offset 0x18, value length the key
 * length less 8, so the value lies inside the key and the row is no larger
 * than header plus key (F-BTREE-067). In every other respect it is a row of
 * refs_wpage_add_row().
 *
 * Return: as refs_wpage_add_row(); -EINVAL when the row is not of that form.
 */
int refs_wpage_add_row_inkey(struct refs_wpage *pg, const struct refs_row *row)
{
	return add_row(pg, row, true);
}

/**
 * refs_wpage_seal() - finish a page and make its reference
 * @pg: the page
 *
 * Writes the key index at the end of the page (plain entries: high 16 bits
 * set, base key 0, node flag 0x08 clear, F-WR-077; with @delta_keys the
 * delta form of F-BTREE-060 with the base key of the arguments, the last
 * entry of an inner node 0xFFFF), the index header and
 * the pass count, leaves the free space zero (spec 030 FR-004) and computes
 * the reference in @pg->ref: the CRC-64 of the whole page (F-CSUM-012,
 * F-CSUM-014) over the page's own LCNs. An inner node needs at least one
 * row, the last of which carries flag 0x0002 (F-BTREE-062). The page takes
 * no more rows afterwards.
 *
 * Return: 0, -EINVAL for a page that is sealed, an inner node that breaks
 * the rule above, or a delta key that does not fit 16 bits.
 */
int refs_wpage_seal(struct refs_wpage *pg)
{
	u32 space, ks, off, i;
	u8 *h;

	if (!pg || !pg->data || pg->sealed)
		return -EINVAL;
	if (pg->level && (!pg->nrows ||
			  !(refs_le16(pg->data + pg->ihdr + pg->prev_row +
				      REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_LAST)))
		return -EINVAL;
	h = pg->data + pg->ihdr;
	space = pg->size - pg->ihdr;
	ks = space - REFS_KIDX_ENTRY_SIZE * pg->nrows;
	off = REFS_IHDR_SIZE;
	for (i = 0; i < pg->nrows; i++) {
		const u8 *row = h + off;
		bool compact = refs_le16(row + REFS_ROW_FLAGS_OFF) &
			       REFS_ROW_FLAG_COMPACT;
		u32 high = REFS_KIDX_PLAIN_HIGH;

		if (pg->delta && !(pg->level && i == pg->nrows - 1)) {
			/*
			 * the key's first u64 minus the base key; of a compact
			 * row the u64 at +0x0C (F-BTREE-060)
			 */
			u64 k = 0;

			if (compact)
				k = refs_le64(row + REFS_CROW_KEY_OFF);
			else if (refs_le16(row + REFS_ROW_KEY_LEN_OFF) >= 8)
				k = refs_le64(row + refs_le16(row + REFS_ROW_KEY_OFF_OFF));
			k -= pg->base_key;
			if (k > 0xFFFF)
				return -EINVAL;
			high = (u32)k << 16;
		}
		refs_put_le32(h + ks + REFS_KIDX_ENTRY_SIZE * i, high | off);
		/* a compact row: length at +0x0A, padded to 8 (F-BTREE-069) */
		off += compact ? align8(refs_le16(row + REFS_CROW_LEN_OFF)) :
		       refs_le32(row + REFS_ROW_SIZE_OFF);
	}
	refs_put_le32(h + REFS_IHDR_ROWS_START_OFF, REFS_IHDR_SIZE);
	refs_put_le32(h + REFS_IHDR_ROWS_END_OFF, pg->rows_end);
	refs_put_le32(h + REFS_IHDR_FREE_OFF, ks - pg->rows_end);
	h[REFS_IHDR_LEVEL_OFF] = pg->level;
	h[REFS_IHDR_NODE_FLAGS_OFF] = pg->node_flags;
	refs_put_le32(h + REFS_IHDR_KIDX_START_OFF, ks);
	refs_put_le32(h + REFS_IHDR_ROW_COUNT_OFF, pg->nrows);
	refs_put_le64(h + REFS_IHDR_BASE_KEY_OFF, pg->delta ? pg->base_key : 0);
	refs_put_le32(h + REFS_IHDR_KIDX_END_OFF, space);
	refs_put_le64(pg->data + REFS_HDR_PASS_OFF, pg->pass);
	pg->sealed = true;
	return refs_pageref_build(&pg->ref, refs_wr_page_csum_type(), pg->self,
				  pg->nclusters, pg->data, pg->size);
}

/**
 * refs_wpage_free() - release a page's buffer
 * @pg: the page, or NULL
 */
void refs_wpage_free(struct refs_wpage *pg)
{
	if (!pg)
		return;
	refs_free(pg->data);
	memset(pg, 0, sizeof(*pg));
}
