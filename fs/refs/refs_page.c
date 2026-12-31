// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_page.c - B+ tree page reading and checks (spec 003 FR-042, FR-050,
 * FR-051). A page is read cluster by cluster (each cluster translated when
 * the table is virtually addressed), its checksum is checked against the
 * reference, then the header and every index structure are checked before
 * any row is used. Rows are only reached through the key index.
 */
#include "refs_cont.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_copy.h"
#include "refs_util.h"

/* Largest level the driver accepts (F-BTREE-030) */
#define REFS_MAX_LEVEL		247
/* Node flags seen on our volumes (F-BTREE-030, F-BTREE-060) */
#define REFS_NODE_KNOWN		0x0F

static int page_bad(const struct refs_page *pg, const char *what)
{
	refs_err_ratelimited("B+ tree page of table 0x%llx: %s",
			     (unsigned long long)pg->table_id, what);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_iroot_parse() - check an index root and read its fields
 * @ir: start of the index root (page +0x50, or the start of a row value
 *	that holds an embedded table, F-REC-002)
 * @avail: bytes available from @ir
 * @out: result
 *
 * Checks the fixed size (at least 0x28) and that the index header lies
 * after it and fits (F-BTREE-016, F-BTREE-017); reads schema and counters
 * (F-BTREE-020, F-BTREE-023, F-BTREE-024). Nothing is logged.
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_iroot_parse(const u8 *ir, u32 avail, struct refs_iroot *out)
{
	return refs_iroot_parse_ex(ir, avail, false, out);
}

/*
 * The root selector a 1.x table of @schema carries at index root +0x06
 * (F-V1X-034): 0 for the object, schema and parent-child tables, 0xE010
 * for the allocators, 1 for directories, records and stream tables; -1
 * for a schema whose selector no fact gives
 */
static int v1x_selector(u32 schema)
{
	switch (schema) {
	case 0xE030:
	case 0xE040:
	case 0xE060:
		return 0;
	case 0xE010:
		return 0xE010;
	case 0x110:
	case 0x120:
	case 0x130:
	case 0x140:
	case 0x150:
		return 1;
	}
	return -1;
}

/**
 * refs_iroot_parse_ex() - refs_iroot_parse() for 3.x or ReFS 1.x
 * @ir: start of the index root
 * @avail: bytes available from @ir
 * @v1x: a 1.x index root (spec 016 T002): its index header is 0x20 bytes
 *	(F-V1X-011), the schema is stored twice (+0x0C, +0x10, F-V1X-035)
 *	and +0x06 is the root selector of that schema (F-V1X-034). A root
 *	whose selector differs starts a chain of roots, which no 1.x volume
 *	we have holds: refused.
 * @out: result
 *
 * Return: 0, -REFS_EFSCORRUPTED, or -EOPNOTSUPP for a 1.x root chain.
 */
int refs_iroot_parse_ex(const u8 *ir, u32 avail, bool v1x,
			struct refs_iroot *out)
{
	u32 ihdr_size = v1x ? REFS_V1X_IHDR_SIZE : REFS_IHDR_SIZE;

	if (avail < REFS_IROOT_MIN_FIXED)
		return -REFS_EFSCORRUPTED;
	out->ihdr_off = refs_le32(ir + REFS_IROOT_IHDR_OFF);
	out->fixed = refs_le16(ir + REFS_IROOT_FIXED_SIZE_OFF);
	if (out->fixed < REFS_IROOT_MIN_FIXED || out->ihdr_off <= out->fixed ||
	    !refs_in_bounds(avail, out->ihdr_off, ihdr_size))
		return -REFS_EFSCORRUPTED;
	out->schema = refs_le32(ir + REFS_IROOT_SCHEMA_OFF);
	out->pages_below = refs_le64(ir + REFS_IROOT_PAGES_BELOW_OFF);
	out->tree_rows = refs_le64(ir + REFS_IROOT_ROW_COUNT_OFF);
	if (v1x) {
		if (refs_le32(ir + REFS_V1X_IROOT_SCHEMA2_OFF) != out->schema)
			return -REFS_EFSCORRUPTED;
		if (v1x_selector(out->schema) !=
		    refs_le16(ir + REFS_V1X_IROOT_SEL_OFF))
			return -EOPNOTSUPP;
	}
	return 0;
}

/*
 * Index root at 0x50 of a root page (F-BTREE-016 to F-BTREE-024), at 0x30
 * on 1.x (F-V1X-011)
 */
static int parse_index_root(struct refs_page *pg)
{
	u32 hdr = pg->v1x ? REFS_V1X_HDR_SIZE : REFS_HDR_SIZE;
	struct refs_iroot ir;
	int ret;

	ret = refs_iroot_parse_ex(pg->data + hdr, pg->size - hdr, pg->v1x, &ir);
	if (ret == -EOPNOTSUPP) {
		refs_err_ratelimited("table 0x%llx: a 1.x root chain",
				     (unsigned long long)pg->table_id);
		return ret;
	}
	if (ret)
		return page_bad(pg, "index root sizes");
	pg->schema = ir.schema;
	pg->pages_below = ir.pages_below;
	pg->tree_rows = ir.tree_rows;
	return 0;
}

/*
 * A compact row (F-BTREE-049): no row header; the u16 at +0x0A is the row
 * length, the 12-byte key sits at +0x0C, the whole row is the value. Only
 * in leaves of trees that allow them (stream tables, F-BTREE-054), and
 * without the flag bits the driver rejects there.
 */
static int check_compact_row(const struct refs_page *pg, u32 off,
			     u32 rows_end, u16 flags)
{
	u16 len;

	if (!pg->compact || pg->level) {
		refs_err_ratelimited("table 0x%llx: compact row where none is allowed",
				     (unsigned long long)pg->table_id);
		return -EOPNOTSUPP;
	}
	if (flags & REFS_CROW_REJECT)
		return page_bad(pg, "compact row flags");
	len = refs_le16(pg->data + off + REFS_CROW_LEN_OFF);
	if (len < REFS_CROW_MIN || !refs_in_bounds(rows_end, off, len))
		return page_bad(pg, "compact row length");
	return 0;
}

/* One live row: inside the row area, key and value inside the row */
static int check_row(const struct refs_page *pg, u32 off, u32 rows_end)
{
	const u8 *r = pg->data + off;
	u32 size, vlen;
	u16 koff, klen, voff, flags;

	/* the flags (+0x08) and a compact row's length (+0x0A) lie here */
	if (!refs_in_bounds(rows_end, off, REFS_ROW_HDR_SIZE))
		return page_bad(pg, "row header outside the row area");
	flags = refs_le16(r + REFS_ROW_FLAGS_OFF);
	/* 1.x has no compact rows (F-V1X-016: extent rows are plain rows) */
	if ((flags & REFS_ROW_FLAG_COMPACT) && pg->v1x)
		return page_bad(pg, "row flags");
	if (flags & REFS_ROW_FLAG_COMPACT)
		return check_compact_row(pg, off, rows_end, flags);
	size = refs_le32(r + REFS_ROW_SIZE_OFF);
	koff = refs_le16(r + REFS_ROW_KEY_OFF_OFF);
	klen = refs_le16(r + REFS_ROW_KEY_LEN_OFF);
	voff = refs_le16(r + REFS_ROW_VAL_OFF_OFF);
	vlen = refs_le32(r + REFS_ROW_VAL_LEN_OFF);

	if (size < REFS_ROW_HDR_SIZE || !refs_in_bounds(rows_end, off, size))
		return page_bad(pg, "row size");
	if ((klen && koff < REFS_ROW_HDR_SIZE) ||
	    !refs_in_bounds(size, koff, klen) ||
	    (vlen && voff < REFS_ROW_HDR_SIZE) ||
	    !refs_in_bounds(size, voff, vlen))
		return page_bad(pg, "key or value outside the row");
	return 0;
}

static int parse_node(struct refs_page *pg);

/*
 * Key index entry @i: the row offset from the index header, 16 bits on 3.x
 * (F-BTREE-038), the full u32 on 1.x (F-V1X-034)
 */
static u32 kidx_off(const struct refs_page *pg, u32 i)
{
	u32 e = refs_le32(pg->data + pg->kidx + REFS_KIDX_ENTRY_SIZE * i);

	return pg->v1x ? e : e & REFS_KIDX_OFF_MASK;
}

/*
 * The table ID of a page (F-BTREE-008): the tree's own. Pages below a
 * record on a volume with boot sector flag 0x20 clear, and on ReFS 1.x, may
 * carry the ID of a folder the record was in before, and one table may mix
 * IDs (F-REC-008 exception, F-WR-125; F-V1X-045 (a)); there any directory
 * ID is accepted: the root 0x600 or 0x701 and up (F-OBJ-022, F-OBJ-023).
 */
static bool table_id_ok(u64 id, u64 table_id, unsigned int flags)
{
	if (id == table_id)
		return true;
	return (flags & REFS_PAGE_ANY_DIR) &&
	       (id == REFS_PAGE_ROOT_DIR_ID || id >= REFS_PAGE_FIRST_DIR_ID);
}

/*
 * ReFS 1.x (spec 016 T002): the 0x30-byte header (F-V1X-005) holds the
 * page's own block number and its table ID (+0x10 zero, +0x18 the ID, see
 * table_id_ok(); Windows checks only the block, F-V1X-030, but a page of a
 * table of its own always carries the table's ID); +0x08 (a clock) and
 * +0x20 to +0x2F (a byte 1 and a counter of failed writes) are not
 * checked. The tree body starts at +0x30 (F-V1X-011): the u32 there
 * leads to the index header, 8 on pages that are not roots.
 */
static int parse_header_v1x(struct refs_page *pg, u64 block, u64 table_id,
			    unsigned int flags)
{
	const u8 *d = pg->data, *h;
	bool expect_root = flags & REFS_PAGE_ROOT;
	u32 ptr;

	if (pg->size < REFS_V1X_HDR_SIZE + 4 + REFS_V1X_IHDR_SIZE)
		return page_bad(pg, "page too small");
	if (refs_le64(d + REFS_V1X_HDR_BLOCK_OFF) != block)
		return page_bad(pg, "own block number");
	if (refs_le64(d + REFS_V1X_HDR_TABLE_HI_OFF) ||
	    !table_id_ok(refs_le64(d + REFS_V1X_HDR_TABLE_OFF), table_id, flags))
		return page_bad(pg, "table ID");
	ptr = refs_le32(d + REFS_V1X_HDR_SIZE);
	if (!refs_in_bounds(pg->size, (u64)REFS_V1X_HDR_SIZE + ptr,
			    REFS_V1X_IHDR_SIZE))
		return page_bad(pg, "index header outside the page");
	pg->ihdr = REFS_V1X_HDR_SIZE + ptr;
	h = d + pg->ihdr;
	pg->level = h[REFS_IHDR_LEVEL_OFF];
	pg->node_flags = h[REFS_IHDR_NODE_FLAGS_OFF];
	pg->root = pg->node_flags & REFS_NODE_ROOT;
	if (pg->root != expect_root)
		return page_bad(pg, "root flag");
	if (pg->root) {
		int ret = parse_index_root(pg);

		if (ret)
			return ret;
	} else if (ptr != REFS_PAGE_NONROOT_IHDR_PTR) {
		return page_bad(pg, "index header offset");
	}
	return parse_node(pg);
}

/**
 * refs_page_parse() - check a page whose checksum was already verified
 * @pg: page with @data and @size set
 * @lcns: the LCNs the page was referenced by (untranslated)
 * @volsig: the volume signature
 * @table_id: the table the page must belong to
 * @flags: REFS_PAGE_ROOT when the page is the root of its tree;
 *	REFS_PAGE_COMPACT when compact rows may occur in a leaf;
 *	REFS_PAGE_ANY_DIR when any directory's table ID is accepted
 *
 * Checks the header (F-BTREE-001, F-BTREE-002, F-BTREE-004, F-BTREE-007,
 * F-BTREE-008), the index root of a root page (F-BTREE-014, F-BTREE-016,
 * F-BTREE-017), the index header (F-BTREE-026 to F-BTREE-037), the key
 * index and every live row (F-BTREE-038, F-BTREE-039, F-BTREE-045). Fills
 * the remaining fields of @pg.
 *
 * Return: 0, -REFS_EFSCORRUPTED or -EOPNOTSUPP.
 */
int refs_page_parse(struct refs_page *pg, const u64 *lcns, u32 volsig,
		    u64 table_id, unsigned int flags)
{
	bool expect_root = flags & REFS_PAGE_ROOT;
	const u8 *d = pg->data, *h;
	unsigned int j;
	u32 ptr;

	pg->table_id = table_id;
	pg->compact = flags & REFS_PAGE_COMPACT;
	pg->v1x = flags & REFS_PAGE_V1X;
	if (pg->v1x)
		return parse_header_v1x(pg, lcns[0], table_id, flags);
	if (pg->size < REFS_HDR_SIZE + 4 + REFS_IHDR_SIZE)
		return page_bad(pg, "page too small");
	if (memcmp(d + REFS_HDR_SIG_OFF, REFS_SIG_PAGE, REFS_SIG_LEN))
		return page_bad(pg, "signature");
	if (refs_le32(d + REFS_HDR_VERSION_OFF) != REFS_HDR_VERSION)
		return page_bad(pg, "header version");
	if (refs_le32(d + REFS_HDR_VOLSIG_OFF) != volsig)
		return page_bad(pg, "volume signature");
	for (j = 0; j < REFS_REF_LCNS; j++)
		if (refs_le64(d + REFS_HDR_SELF_LCN_OFF + 8 * j) != lcns[j])
			return page_bad(pg, "self LCN");
	if (refs_le64(d + REFS_HDR_TABLE_HI_OFF) ||
	    !table_id_ok(refs_le64(d + REFS_HDR_TABLE_LO_OFF), table_id, flags))
		return page_bad(pg, "table ID");

	ptr = refs_le32(d + REFS_PAGE_IHDR_PTR_OFF);
	if (!refs_in_bounds(pg->size, (u64)REFS_PAGE_IHDR_PTR_OFF + ptr,
			    REFS_IHDR_SIZE))
		return page_bad(pg, "index header outside the page");
	pg->ihdr = REFS_PAGE_IHDR_PTR_OFF + ptr;
	h = d + pg->ihdr;
	pg->level = h[REFS_IHDR_LEVEL_OFF];
	pg->node_flags = h[REFS_IHDR_NODE_FLAGS_OFF];
	pg->root = pg->node_flags & REFS_NODE_ROOT;
	if (pg->root != expect_root)
		return page_bad(pg, "root flag");
	if (pg->root) {
		int ret = parse_index_root(pg);

		if (ret)
			return ret;
	} else if (ptr != REFS_PAGE_NONROOT_IHDR_PTR) {
		return page_bad(pg, "index header offset");
	}
	return parse_node(pg);
}

/*
 * The checks every node gets, in a page or embedded in a row value: node
 * flags and level (F-BTREE-029, F-BTREE-030), the index header bounds
 * (F-BTREE-026, F-BTREE-037), the key index and every live row
 * (F-BTREE-038, F-BTREE-039, F-BTREE-045). @pg->ihdr, @pg->level and
 * @pg->node_flags are set.
 */
static int parse_node(struct refs_page *pg)
{
	const u8 *d = pg->data, *h = d + pg->ihdr;
	u32 space, rs, re, ks, ke, i;

	/* node flags and level (F-BTREE-029, F-BTREE-030) */
	if (pg->node_flags & ~REFS_NODE_KNOWN)
		return page_bad(pg, "unknown node flags");
	if (pg->node_flags & REFS_NODE_INNER ?
	    pg->level < 1 || pg->level > REFS_MAX_LEVEL : pg->level != 0)
		return page_bad(pg, "level");

	/* order and room of the areas (F-BTREE-026, F-BTREE-037) */
	space = pg->size - pg->ihdr;
	rs = refs_le32(h + REFS_IHDR_ROWS_START_OFF);
	re = refs_le32(h + REFS_IHDR_ROWS_END_OFF);
	ks = refs_le32(h + REFS_IHDR_KIDX_START_OFF);
	/* 1.x: a 0x20-byte header, the key index end at +0x18 (F-V1X-011) */
	ke = refs_le32(h + (pg->v1x ? REFS_V1X_IHDR_KIDX_END_OFF :
			    REFS_IHDR_KIDX_END_OFF));
	pg->nrows = refs_le32(h + REFS_IHDR_ROW_COUNT_OFF);
	if (rs < (pg->v1x ? REFS_V1X_IHDR_SIZE : REFS_IHDR_SIZE) ||
	    rs % 8 || rs > re || re > ks || ks > ke ||
	    ke > space || (ke - ks) / REFS_KIDX_ENTRY_SIZE < pg->nrows)
		return page_bad(pg, "index header bounds");
	/*
	 * An inner node leads to its children through its rows: without one
	 * it is not a node, and every walk takes its last row (nrows - 1)
	 */
	if (pg->level && !pg->nrows)
		return page_bad(pg, "inner node without rows");
	pg->kidx = pg->ihdr + ks;

	/* every live row (F-BTREE-038, F-BTREE-045) */
	for (i = 0; i < pg->nrows; i++) {
		u32 off = kidx_off(pg, i);
		int ret;

		/*
		 * Inside the row area: on 1.x the offset is a full u32, and
		 * ihdr + off would wrap below the index header (review fourth
		 * pass); a row there is never read
		 */
		if (off < rs || off >= re)
			return page_bad(pg, "row outside the row area");
		ret = check_row(pg, pg->ihdr + off, pg->ihdr + re);
		if (ret)
			return ret;
	}
	return 0;
}

/**
 * refs_page_row() - get a live row of a checked page
 * @pg: a page that passed refs_page_parse()
 * @i: index in the key index, below @pg->nrows
 * @row: result; pointers into the page
 */
void refs_page_row(const struct refs_page *pg, u32 i, struct refs_row *row)
{
	u32 off = pg->ihdr + kidx_off(pg, i);
	const u8 *r = pg->data + off;

	row->flags = refs_le16(r + REFS_ROW_FLAGS_OFF);
	if (row->flags & REFS_ROW_FLAG_COMPACT) {	/* checked in parse */
		row->key = r + REFS_CROW_KEY_OFF;
		row->key_len = REFS_CROW_KEY_LEN;
		row->val = r;
		row->val_len = refs_le16(r + REFS_CROW_LEN_OFF);
		return;
	}
	row->key_len = refs_le16(r + REFS_ROW_KEY_LEN_OFF);
	row->key = r + refs_le16(r + REFS_ROW_KEY_OFF_OFF);
	row->val_len = refs_le32(r + REFS_ROW_VAL_LEN_OFF);
	row->val = r + refs_le16(r + REFS_ROW_VAL_OFF_OFF);
}

/**
 * refs_node_embedded() - check a root node embedded in a row value
 * @pg: an empty structure to fill; @pg->data will point into @val
 * @val: the row value, starting with an index root (F-REC-002)
 * @len: its length
 * @table_id: the table its child pages belong to (F-REC-008), for messages
 *	and later reads
 * @flags: REFS_PAGE_COMPACT when compact rows may occur in a leaf
 *
 * The value lies inside a page that was already verified, so there is no
 * header and no checksum: the index root (F-BTREE-016, F-BTREE-017), then
 * the same node checks as a page. The node's root flag is not checked
 * (embedded roots are roots by position).
 *
 * Return: 0, -REFS_EFSCORRUPTED or -EOPNOTSUPP.
 */
int refs_node_embedded(struct refs_page *pg, const u8 *val, u32 len,
		       u64 table_id, unsigned int flags)
{
	struct refs_iroot ir;
	const u8 *h;

	/* borrowed: never written, never freed (refs_page_put()) */
	pg->data = (u8 *)val;
	pg->size = len;
	pg->borrowed = true;
	pg->table_id = table_id;
	pg->compact = flags & REFS_PAGE_COMPACT;
	pg->v1x = flags & REFS_PAGE_V1X;
	pg->root = true;
	if (refs_iroot_parse_ex(val, len, pg->v1x, &ir))
		return page_bad(pg, "embedded index root");
	pg->schema = ir.schema;
	pg->pages_below = ir.pages_below;
	pg->tree_rows = ir.tree_rows;
	pg->ihdr = ir.ihdr_off;
	h = val + pg->ihdr;
	pg->level = h[REFS_IHDR_LEVEL_OFF];
	pg->node_flags = h[REFS_IHDR_NODE_FLAGS_OFF];
	return parse_node(pg);
}

/**
 * refs_page_put() - release a page from refs_page_read() or an embedded
 *	node
 * @pg: the page, or NULL
 */
void refs_page_put(struct refs_page *pg)
{
	if (!pg)
		return;
	if (pg->cref)
		pg->cops->release(pg->cache, pg->cref);
	else if (!pg->borrowed)
		refs_free(pg->data);
	refs_free(pg);
}

/* spec 056 FR-023: a page read from a view of a mirror copy */
struct page_copy_ctx {
	const struct refs_vbr *v;
	const struct refs_pageref *ref;
	const u64 *lcn;
	u32 size;
};

static int page_copy_read(void *ctx, struct refs_dev *dev, u8 *buf)
{
	const struct page_copy_ctx *p = ctx;
	u32 i;
	int ret;

	for (i = 0; i < p->v->clusters_per_page; i++) {
		ret = refs_read_cluster(dev, p->v, p->lcn[i],
					buf + i * p->v->cluster_size);
		if (ret)
			return ret;
	}
	return 0;
}

static bool page_copy_verify(void *ctx, const u8 *buf)
{
	const struct page_copy_ctx *p = ctx;

	return !refs_pageref_verify(p->ref, buf, p->size);
}

/*
 * The page from the first view that verifies, into @pg->data; the bytes
 * go nowhere else (FR-028). 0 or a negative errno (the caller keeps its
 * own error then).
 */
static int page_from_copy(const struct refs_pctx *pc,
			  const struct refs_pageref *ref,
			  const struct refs_pcache_key *key, u64 table_id,
			  struct refs_page *pg)
{
	struct page_copy_ctx p = { pc->v, ref, key->lcn, pg->size };
	struct refs_copy_job j;
	char what[48];

	snprintf(what, sizeof(what), "table 0x%llx: page",
		 (unsigned long long)table_id);
	j.what = what;
	j.voff = key->lcn[0] * pc->v->cluster_size;
	j.len = pg->size;
	j.read = page_copy_read;
	j.verify = page_copy_verify;
	j.ctx = &p;
	return refs_copy_rescue(pc->copies, &j, pg->data, NULL);
}

/**
 * refs_page_read() - read and check a B+ tree page
 * @pc: device, geometry and volume signature
 * @cmap: container map for a virtually addressed table, NULL for a table
 *	addressed with real LCNs (F-CONT-012, F-CKPT-042)
 * @ref: the reference naming the page
 * @table_id: the table the page must belong to
 * @flags: as for refs_page_parse()
 * @out: the page; release with refs_page_put()
 *
 * Every cluster is translated on its own (F-CONT-011); on ReFS 1.x the
 * page is the 16 KiB block the reference names, untranslated (F-V1X-004,
 * F-V1X-006), and @cmap is not used. The checksum must
 * be CRC-64 (F-CSUM-012) and match the whole page (F-CSUM-014). With a
 * verified-page cache (spec 012) a page read and verified before under
 * the same real locations, expected checksum and table is taken from it;
 * the parse runs either way.
 *
 * Return: 0 or a negative errno.
 */
int refs_page_read(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		   const struct refs_pageref *ref, u64 table_id,
		   unsigned int flags, struct refs_page **out)
{
	const struct refs_vbr *v = pc->v;
	struct refs_pcache_key key;
	struct refs_page *pg;
	u32 i;
	int ret;

	if (ref->csum_type != REFS_CSUM_CRC64) {
		refs_err_ratelimited("table 0x%llx: page checksum type %u",
				     (unsigned long long)table_id, ref->csum_type);
		return -REFS_EFSCORRUPTED;
	}
	pg = refs_zalloc(sizeof(*pg));
	if (!pg)
		return -ENOMEM;
	pg->size = v->page_size;
	pg->table_id = table_id;

	memset(&key, 0, sizeof(key));
	key.digest = ref->digest;
	key.table_id = table_id;
	key.size = pg->size;
	key.csum_type = ref->csum_type;
	if (v->v1x) {
		key.lcn[0] = ref->lcn[0];	/* a block number, F-V1X-004 */
		flags |= REFS_PAGE_V1X;
	}
	for (i = 0; i < v->clusters_per_page; i++) {
		u64 lcn = ref->lcn[i];

		ret = cmap ? refs_vlcn_to_lcn(cmap, lcn, &lcn) : 0;
		if (ret)
			goto fail;
		key.lcn[i] = lcn;
	}
	if (pc->cache) {
		/* a hit: the verified page by reference, not copied (T008) */
		pg->data = (u8 *)pc->cops->get(pc->cache, &key, &pg->cref);
		if (pg->data) {
			pg->cops = pc->cops;
			pg->cache = pc->cache;
			goto parse;
		}
	}
	/* filled whole below (every cluster): not zeroed */
	pg->data = refs_alloc(pg->size);
	if (!pg->data) {
		ret = -ENOMEM;
		goto fail;
	}
	for (i = 0; i < v->clusters_per_page; i++) {
		ret = refs_read_cluster(pc->dev, v, key.lcn[i],
					pg->data + i * v->cluster_size);
		if (ret)
			break;
	}
	if (!ret && v->v1x)
		ret = refs_read_v1x_block(pc->dev, v, key.lcn[0], pg->data);
	/*
	 * spec 056 FR-023, FR-029: a device error or a bad checksum keeps
	 * its own line (what the volume's device gave, as without views);
	 * with views a second line follows with each view's outcome and
	 * which one served the read. Two lines, because the first is the
	 * same with and without views (093, FR-021) and the second only
	 * exists with views.
	 */
	if (!ret) {
		ret = refs_pageref_verify(ref, pg->data, pg->size);
		if (ret)
			/*
			 * spec 056 FR-021: the volume byte offset, for
			 * sspaces-check; a page of several clusters: its first
			 * one; 1.x: a 16 KiB block number (F-V1X-004)
			 */
			refs_err_ratelimited("table 0x%llx: page at LCN %llu (volume offset %llu%s) has a bad checksum",
					     (unsigned long long)table_id,
					     (unsigned long long)ref->lcn[0],
					     (unsigned long long)key.lcn[0] *
					     (v->v1x ? REFS_V1X_BLOCK_SIZE :
					      v->cluster_size),
					     !v->v1x && v->clusters_per_page > 1 ?
					     " of its first cluster" : "");
	} else if (ret == -EIO && pc->copies) {
		refs_err_ratelimited("table 0x%llx: page at LCN %llu (volume offset %llu) cannot be read (device error)",
				     (unsigned long long)table_id,
				     (unsigned long long)ref->lcn[0],
				     (unsigned long long)key.lcn[0] *
				     v->cluster_size);
	}
	if ((ret == -EIO || ret == -REFS_EFSBADCRC) && !v->v1x && pc->copies &&
	    !page_from_copy(pc, ref, &key, table_id, pg))
		ret = 0;	/* served from a view of a mirror copy (056) */
	if (ret)
		goto fail;
	/* the cache takes the buffer over (no copy) when it keeps it */
	if (pc->cache && !pc->cops->put(pc->cache, &key, pg->data, &pg->cref)) {
		pg->cops = pc->cops;
		pg->cache = pc->cache;
	}
parse:
	ret = refs_page_parse(pg, ref->lcn, pc->volsig, table_id, flags);
	if (ret)
		goto fail;
	if (pc->seen)
		pc->seen(pc->seen_ctx, key.lcn, v->v1x ? 1 : v->clusters_per_page,
			 pg);
	*out = pg;
	return 0;
fail:
	refs_page_put(pg);
	return ret;
}
