// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_own.c - the second index root of a ReFS 1.x table: the clusters
 * it owns and the pages in them (spec 057 FR-011b, FR-021, F-V1X-051).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Writer choices, not format facts:
 *  - every word of a second root and of its rows is checked when it is read,
 *    also those that follow from others: a table whose second root is not
 *    what F-V1X-051 describes is refused before it is changed, because a
 *    wrong bit here gives a page in use away;
 *  - a second root of level 1 is read with its leaves before a change; every
 *    leaf whose rows change moves once per transaction, as any page does;
 *  - a full leaf splits as other tables do: 90 % of a page stay left (seen on
 *    Windows: 21 rows in a leaf behind a split one, F-V1X-051);
 *  - a leaf without rows goes, leaves are not merged, and the root does not
 *    go back to level 0;
 *  - free space is written as zeros, the rows without gaps in order;
 *  - a page goes to the lowest clear block of the clusters the table has,
 *    and to the first block of a new cluster when there is none;
 *  - a cluster whose last page went stays with the table until the pages of
 *    the transaction have their places (refs_w1x_own_trim()): a table of one
 *    page then moves inside its cluster and no row of table 0x0D changes.
 */
#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_w1x_alloc.h"
#include "refs_wnode.h"

/* The index root (F-V1X-051) */
#define OWN_ROOT_SIZE		0x38
#define OWN_ROOT_WORD4		0xE0200028U	/* fixed part 0x28, selector */
#define OWN_ROOT_FLAGS		1		/* no root behind this one */
#define OWN_ROOT_SCHEMA		REFS_W1X_OWN_SCHEMA
#define OWN_ROOT_BLOCKS_OFF	0x28
#define OWN_ROOT_CLEAR_OFF	0x30
/* A row: header, then the value, which starts with the key */
#define OWN_ROW_SIZE		0x50
#define OWN_KEY_LEN		REFS_W1X_OWN_KEY
#define OWN_VAL_LEN		REFS_W1X_OWN_VAL
#define OWN_IHDR_FREE_OFF	0x08
/* A child row of level 1: header, key (none in the last one), reference */
#define OWN_CHILD_SIZE		(REFS_ROW_HDR_SIZE + OWN_KEY_LEN + REFS_V1X_REF_SIZE)
#define OWN_LAST_SIZE		(REFS_ROW_HDR_SIZE + REFS_V1X_REF_SIZE)
/* The second word of a separator (F-V1X-061) */
#define OWN_SEP_WORD		1
/* New rows that fill a leaf again after a split */
#define OWN_LEAF_FREE		(REFS_W1X_OWN_LEAF - REFS_W1X_OWN_LEFT)

static int own_bad(const char *what)
{
	refs_err_ratelimited("second index root of a table: %s", what);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_w1x_bm_words() - the words of an allocator row that follow from its
 *	bitmap (F-WR-092)
 * @bm: the bitmap, bit k of byte i for bit 8i + k, set for in use
 * @bits: its bits
 * @clear: set to the clear bits (+0x1C)
 * @from: set to where the first longest run of clear bits starts (+0x20), 0
 *	when no bit is clear
 * @run: set to its length (+0x24)
 */
void refs_w1x_bm_words(const u8 *bm, u32 bits, u32 *clear, u32 *from, u32 *run)
{
	u32 i, cur = 0;

	*clear = 0;
	*from = 0;
	*run = 0;
	for (i = 0; i < bits; i++) {
		if (bm[i / 8] & (1U << (i % 8))) {
			cur = 0;
			continue;
		}
		(*clear)++;
		if (++cur > *run) {
			*run = cur;
			*from = i + 1 - cur;
		}
	}
}

/**
 * refs_w1x_own_init() - a second root without rows
 * @o: overwritten
 * @len: its bytes: from the end of the first root's key index to the end of
 *	the page or of the record value
 *
 * What a new file record has (F-V1X-046). Release with
 * refs_w1x_own_release().
 *
 * Return: 0, -EINVAL for a length no table has, or -ENOMEM.
 */
int refs_w1x_own_init(struct refs_w1x_own *o, u32 len)
{
	memset(o, 0, sizeof(*o));
	if (len % 8 || len < REFS_W1X_OWN_HEAD + REFS_W1X_OWN_ROW ||
	    (len - REFS_W1X_OWN_HEAD) / REFS_W1X_OWN_ROW > REFS_W1X_OWN_MAX)
		return -EINVAL;
	o->len = len;
	o->cap = (len - REFS_W1X_OWN_HEAD) / REFS_W1X_OWN_ROW;
	o->room = o->cap;
	o->rows = refs_zalloc(o->room * sizeof(*o->rows));
	return o->rows ? 0 : -ENOMEM;
}

/**
 * refs_w1x_own_release() - free what the rows own
 * @o: the rows, or NULL
 */
void refs_w1x_own_release(struct refs_w1x_own *o)
{
	if (!o)
		return;
	refs_free(o->rows);
	refs_free(o->leaf);
	refs_free(o->raw);
	memset(o, 0, sizeof(*o));
}

/* The most leaves the child rows in the root can name */
static u32 leaves_max(const struct refs_w1x_own *o)
{
	return 1 + (o->len - REFS_W1X_OWN_HEAD - (OWN_LAST_SIZE + 4)) /
		   (OWN_CHILD_SIZE + 4);
}

static int rows_room(struct refs_w1x_own *o, u32 need)
{
	struct refs_w1x_orow *n;
	u32 room = o->room;

	if (need <= room)
		return 0;
	while (room < need)
		room += room / 2 + 1;
	n = refs_zalloc((size_t)room * sizeof(*n));
	if (!n)
		return -ENOMEM;
	memcpy(n, o->rows, o->n * sizeof(*n));
	refs_free(o->rows);
	o->rows = n;
	o->room = room;
	return 0;
}

/* Rows [@lo, @hi) are those of leaf @i; without leaves all rows are one */
static void leaf_rows(const struct refs_w1x_own *o, u32 i, u32 *lo, u32 *hi)
{
	u64 from = i ? o->leaf[i - 1].hi : 0;
	u32 k = 0;

	while (i && k < o->n && o->rows[k].start <= from)
		k++;
	*lo = k;
	while (k < o->n && o->rows[k].start <= o->leaf[i].hi)
		k++;
	*hi = k;
}

/* The row of @start changed, is new or goes: its leaf has to be written */
static void leaf_mark(struct refs_w1x_own *o, u64 start)
{
	u32 i = 0;

	if (!o->nleaf)
		return;
	while (o->leaf[i].hi < start)
		i++;
	o->leaf[i].dirty = true;
}

/**
 * refs_w1x_own_copy() - copy the rows
 * @dst: overwritten; released by the caller
 * @src: the rows
 *
 * A copy taken before a series of changes is also how they are undone.
 *
 * Return: 0 or -ENOMEM (@dst is then empty).
 */
int refs_w1x_own_copy(struct refs_w1x_own *dst, const struct refs_w1x_own *src)
{
	struct refs_w1x_own c = *src;

	c.rows = refs_zalloc((size_t)c.room * sizeof(*c.rows));
	c.leaf = c.nleaf ? refs_alloc(c.nleaf * sizeof(*c.leaf)) : NULL;
	c.raw = c.raw ? refs_alloc(c.len) : NULL;
	if (!c.rows || !c.leaf != !src->nleaf || !c.raw != !src->raw) {
		refs_w1x_own_release(&c);
		memset(dst, 0, sizeof(*dst));
		return -ENOMEM;
	}
	memcpy(c.rows, src->rows, c.n * sizeof(*c.rows));
	if (c.leaf)
		memcpy(c.leaf, src->leaf, c.nleaf * sizeof(*c.leaf));
	if (c.raw)
		memcpy(c.raw, src->raw, c.len);
	*dst = c;
	return 0;
}

/* The value of one row; the key is its start, so it needs no look */
static int row_decode(struct refs_w1x_orow *r, const u8 *v, u64 nblocks)
{
	u32 clear, from, run;
	u64 map;

	r->start = refs_le64(v);
	map = refs_le64(v + 0x38);
	if (r->start % REFS_W1X_CLUSTER ||
	    r->start >= nblocks - nblocks % REFS_W1X_CLUSTER)
		return own_bad("cluster outside the volume");
	if (refs_le64(v + 0x08) != REFS_W1X_CLUSTER ||
	    refs_le32(v + 0x10) != OWN_VAL_LEN ||
	    refs_le32(v + 0x14) != REFS_W1X_CLUSTER ||
	    refs_le32(v + 0x18) || refs_le32(v + 0x28) != 1 ||
	    refs_le32(v + 0x2C) || refs_le32(v + 0x30) != 0x38 ||
	    refs_le32(v + 0x34) != 8 || map >> REFS_W1X_CLUSTER)
		return own_bad("words of a row");
	r->set = (u8)map;
	refs_w1x_bm_words(&r->set, REFS_W1X_CLUSTER, &clear, &from, &run);
	if (refs_le32(v + 0x1C) != clear || refs_le32(v + 0x20) != from ||
	    refs_le32(v + 0x24) != run)
		return own_bad("a row's words against its bits");
	return 0;
}

/* The row with value @v behind the others */
static int row_add(struct refs_w1x_own *o, const u8 *v, u64 nblocks, u32 *clear)
{
	int ret = rows_room(o, o->n + 1);

	if (!ret)
		ret = row_decode(&o->rows[o->n], v, nblocks);
	if (ret)
		return ret;
	if (o->n && o->rows[o->n].start <= o->rows[o->n - 1].start)
		return own_bad("order of the rows");
	*clear += refs_le32(v + 0x1C);
	o->n++;
	return 0;
}

/**
 * refs_w1x_own_decode() - read a second root
 * @o: overwritten; release with refs_w1x_own_release()
 * @p: its first byte
 * @len: bytes to the end of the page or record value
 * @nblocks: blocks of the volume
 * @uncounted: a file record whose own tree is at level 0: its count of rows
 *	is 0 whatever it holds
 *
 * The leaves of a second root of level 1 are not read: refs_w1x_own_open().
 *
 * Return: 0, -REFS_EFSCORRUPTED for one that is not of the form of
 * F-V1X-051 or whose rows, words and totals disagree, -EINVAL for a length no
 * table has, or -ENOMEM.
 */
int refs_w1x_own_decode(struct refs_w1x_own *o, const u8 *p, u32 len,
			u64 nblocks, bool uncounted)
{
	const u8 *h = p + OWN_ROOT_SIZE;
	u32 space = len - OWN_ROOT_SIZE, re, ks, n, i, clear = 0;
	u8 level, flags;
	u64 count;
	int ret;

	ret = refs_w1x_own_init(o, len);
	if (ret)
		return ret;
	if (refs_le32(p) != OWN_ROOT_SIZE ||
	    refs_le32(p + 0x04) != OWN_ROOT_WORD4 ||
	    refs_le32(p + 0x08) != OWN_ROOT_FLAGS ||
	    refs_le32(p + REFS_IROOT_SCHEMA_OFF) != OWN_ROOT_SCHEMA ||
	    refs_le32(p + REFS_V1X_IROOT_SCHEMA2_OFF) != OWN_ROOT_SCHEMA ||
	    refs_le32(p + 0x14))
		return own_bad("words of the index root");
	re = refs_le32(h + REFS_IHDR_ROWS_END_OFF);
	ks = refs_le32(h + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(h + REFS_IHDR_ROW_COUNT_OFF);
	level = h[REFS_IHDR_LEVEL_OFF];
	flags = h[REFS_IHDR_NODE_FLAGS_OFF];
	if (refs_le32(h) != REFS_V1X_IHDR_SIZE || re < REFS_V1X_IHDR_SIZE ||
	    re > ks || ks > space || n > (space - ks) / 4 ||
	    ks + 4 * n != space ||
	    refs_le32(h + REFS_V1X_IHDR_KIDX_END_OFF) != space ||
	    refs_le16(h + REFS_IHDR_NODE_FLAGS_OFF + 1) || refs_le32(h + 0x1C) ||
	    flags != (REFS_NODE_ROOT | (level ? REFS_NODE_INNER : 0)))
		return own_bad("index header");
	if (level) {
		if (!n || refs_le64(p + REFS_IROOT_PAGES_BELOW_OFF) < n)
			return own_bad("level 1 without a page below");
		o->raw = refs_alloc(len);
		if (!o->raw)
			return -ENOMEM;
		memcpy(o->raw, p, len);
		return 0;
	}
	if (n > o->cap || refs_le64(p + REFS_IROOT_PAGES_BELOW_OFF) ||
	    refs_le32(h + OWN_IHDR_FREE_OFF) !=
	    space - REFS_V1X_IHDR_SIZE - n * (OWN_ROW_SIZE + 4))
		return own_bad("counts");
	for (i = 0; i < n; i++) {
		u32 off = refs_le32(h + ks + 4 * i);
		const u8 *r = h + off;

		if (off < REFS_V1X_IHDR_SIZE || off % 4 || off > re ||
		    re - off < OWN_ROW_SIZE)
			return own_bad("key index");
		if (refs_le32(r + REFS_ROW_SIZE_OFF) != OWN_ROW_SIZE ||
		    refs_le16(r + REFS_ROW_KEY_OFF_OFF) != REFS_ROW_HDR_SIZE ||
		    refs_le16(r + REFS_ROW_KEY_LEN_OFF) != OWN_KEY_LEN ||
		    refs_le16(r + REFS_ROW_FLAGS_OFF) ||
		    refs_le16(r + REFS_ROW_VAL_OFF_OFF) != REFS_ROW_HDR_SIZE ||
		    refs_le32(r + REFS_ROW_VAL_LEN_OFF) != OWN_VAL_LEN)
			return own_bad("header of a row");
		ret = row_add(o, r + REFS_ROW_HDR_SIZE, nblocks, &clear);
		if (ret)
			return ret;
	}
	count = refs_le64(p + REFS_IROOT_ROW_COUNT_OFF);
	if ((count != n && !(uncounted && !count)) ||
	    refs_le64(p + OWN_ROOT_BLOCKS_OFF) != REFS_W1X_CLUSTER * (u64)n ||
	    refs_le64(p + OWN_ROOT_CLEAR_OFF) != clear)
		return own_bad("totals against its rows");
	return 0;
}

/* The child row at @r, @left bytes to the end of the rows: a leaf more */
static int child_add(struct refs_w1x_own *o, const u8 *r, u32 left, bool last)
{
	struct refs_w1x_oleaf *l = &o->leaf[o->nleaf];
	u32 klen = last ? 0 : OWN_KEY_LEN;
	u64 below = o->nleaf ? l[-1].hi : 0;
	int ret;

	if (left < REFS_ROW_HDR_SIZE + klen + REFS_V1X_REF_SIZE ||
	    refs_le32(r + REFS_ROW_SIZE_OFF) > left ||
	    refs_le16(r + REFS_ROW_KEY_OFF_OFF) != REFS_ROW_HDR_SIZE ||
	    refs_le16(r + REFS_ROW_KEY_LEN_OFF) != klen ||
	    refs_le16(r + REFS_ROW_FLAGS_OFF) !=
	    (last ? REFS_ROW_FLAG_LAST : 0) ||
	    refs_le16(r + REFS_ROW_VAL_OFF_OFF) != REFS_ROW_HDR_SIZE + klen ||
	    refs_le32(r + REFS_ROW_VAL_LEN_OFF) != REFS_V1X_REF_SIZE)
		return own_bad("header of a child row");
	r += REFS_ROW_HDR_SIZE;
	l->hi = last ? U64_MAX : refs_le64(r);
	if (l->hi <= below || (!last && refs_le64(r + 8) != OWN_SEP_WORD))
		return own_bad("separator");
	ret = refs_pageref_parse(r + klen, REFS_V1X_REF_SIZE, REFS_V1X_REF_SIZE,
				 0, &l->ref);
	if (ret)
		return ret;
	l->placed = true;
	o->nleaf++;
	return 0;
}

/* The rows of leaf @i, whose separators they have to lie between */
static int leaf_read(struct refs_w1x_own *o, u32 i, struct refs_pctx *pc,
		     u64 table_id, unsigned int flags, u32 *clear)
{
	struct refs_page *pg;
	u32 k;
	int ret = refs_page_read(pc, NULL, &o->leaf[i].ref, table_id, flags, &pg);

	if (ret)
		return ret;
	if (pg->level)
		ret = own_bad("a leaf of another level");
	for (k = 0; k < pg->nrows && !ret; k++) {
		struct refs_row r;

		refs_page_row(pg, k, &r);
		if (r.val_len != OWN_VAL_LEN || r.key_len != OWN_KEY_LEN ||
		    r.flags || memcmp(r.key, r.val, OWN_KEY_LEN)) {
			ret = own_bad("header of a row in a leaf");
			break;
		}
		ret = row_add(o, r.val, pc->v->v1x_blocks, clear);
		if (!ret && (o->rows[o->n - 1].start > o->leaf[i].hi ||
			     (i && o->rows[o->n - 1].start <= o->leaf[i - 1].hi)))
			ret = own_bad("a row outside the separators of its leaf");
	}
	refs_page_put(pg);
	return ret;
}

/* Is the page of leaf @i one of the table's pages */
static bool leaf_owned(const struct refs_w1x_own *o, u32 i)
{
	u64 b = o->leaf[i].ref.lcn[0];
	u32 k;

	for (k = 0; k < o->n; k++)
		if (o->rows[k].start == b - b % REFS_W1X_CLUSTER)
			return o->rows[k].set & (1U << (b % REFS_W1X_CLUSTER));
	return false;
}

/**
 * refs_w1x_own_open() - read the leaves of a second root of level 1
 * @o: the second root as refs_w1x_own_decode() left it; nothing to do at
 *	level 0 or when it is open
 * @pc: the volume
 * @table_id: the table ID on the pages of the table (of a file: its folder's)
 * @file: a file's; its leaves can carry the ID of a folder it was in before
 *	(F-V1X-045 (a))
 *
 * The count of rows at +0x20 is not looked at: that of a record is only a
 * hint (F-V1X-051). The blocks and clear bits must be right.
 *
 * Return: 0; -EFBIG for level 2, never seen (OQ-32); -REFS_EFSCORRUPTED when
 * the leaves are not what the root says; -ENOMEM; or the reader's error. @o is
 * as it was on an error.
 */
int refs_w1x_own_open(struct refs_w1x_own *o, struct refs_pctx *pc,
		      u64 table_id, bool file)
{
	const u8 *p = o->raw, *h;
	u32 ks, re, n, i, clear = 0;
	int ret = 0;

	if (!p)
		return 0;
	h = p + OWN_ROOT_SIZE;
	n = refs_le32(h + REFS_IHDR_ROW_COUNT_OFF);
	if (h[REFS_IHDR_LEVEL_OFF] > 1) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "not supported yet: a 1.x table with too many pages (OQ-32)");
		return -EFBIG;
	}
	if (refs_le64(p + REFS_IROOT_PAGES_BELOW_OFF) != n || n > leaves_max(o))
		return own_bad("pages below against the child rows");
	ks = refs_le32(h + REFS_IHDR_KIDX_START_OFF);
	re = refs_le32(h + REFS_IHDR_ROWS_END_OFF);
	o->leaf = refs_zalloc(n * sizeof(*o->leaf));
	if (!o->leaf)
		return -ENOMEM;
	for (i = 0; i < n && !ret; i++) {
		u32 off = refs_le32(h + ks + 4 * i);

		ret = off < REFS_V1X_IHDR_SIZE || off % 4 || off > re ?
		      own_bad("key index") :
		      child_add(o, h + off, re - off, i == n - 1);
	}
	for (i = 0; i < n && !ret; i++)
		ret = leaf_read(o, i, pc, table_id, file ? REFS_PAGE_ANY_DIR : 0,
				&clear);
	for (i = 0; i < n && !ret; i++)
		if (!leaf_owned(o, i))
			ret = own_bad("a leaf that is no page of the table");
	if (!ret &&
	    (refs_le64(p + OWN_ROOT_BLOCKS_OFF) != REFS_W1X_CLUSTER * (u64)o->n ||
	     refs_le64(p + OWN_ROOT_CLEAR_OFF) != clear))
		ret = own_bad("totals against its rows");
	if (ret) {
		refs_free(o->leaf);
		o->leaf = NULL;
		o->nleaf = 0;
		o->n = 0;
		return ret;
	}
	refs_free(o->raw);
	o->raw = NULL;
	return 0;
}

/**
 * refs_w1x_own_ref_off() - where a second root names a leaf
 * @o: the second root, open and of level 1
 * @i: the leaf
 *
 * Return: the offset of the page reference in what refs_w1x_own_encode()
 * writes.
 */
u32 refs_w1x_own_ref_off(const struct refs_w1x_own *o, u32 i)
{
	return REFS_W1X_OWN_HEAD + i * OWN_CHILD_SIZE + REFS_ROW_HDR_SIZE +
	       (i + 1 < o->nleaf ? OWN_KEY_LEN : 0);
}

/* The value of row @r of a second root; its clear bits are counted */
static void row_encode(const struct refs_w1x_orow *r, u8 *v, u32 *all)
{
	u32 clear, from, run;

	refs_w1x_bm_words(&r->set, REFS_W1X_CLUSTER, &clear, &from, &run);
	*all += clear;
	refs_put_le64(v, r->start);
	refs_put_le64(v + 0x08, REFS_W1X_CLUSTER);
	refs_put_le32(v + 0x10, OWN_VAL_LEN);
	refs_put_le32(v + 0x14, REFS_W1X_CLUSTER);
	refs_put_le32(v + 0x1C, clear);
	refs_put_le32(v + 0x20, from);
	refs_put_le32(v + 0x24, run);
	refs_put_le32(v + 0x28, 1);
	refs_put_le32(v + 0x30, 0x38);
	refs_put_le32(v + 0x34, 8);
	refs_put_le64(v + 0x38, r->set);
}

/* The child row of leaf @i */
static int child_encode(const struct refs_w1x_own *o, u32 i, u8 *row, u32 *size)
{
	u32 klen = i + 1 < o->nleaf ? OWN_KEY_LEN : 0;
	u8 *v = row + REFS_ROW_HDR_SIZE;

	*size = REFS_ROW_HDR_SIZE + klen + REFS_V1X_REF_SIZE;
	refs_put_le32(row + REFS_ROW_SIZE_OFF, *size);
	refs_put_le16(row + REFS_ROW_KEY_OFF_OFF, REFS_ROW_HDR_SIZE);
	refs_put_le16(row + REFS_ROW_KEY_LEN_OFF, klen);
	refs_put_le16(row + REFS_ROW_FLAGS_OFF, klen ? 0 : REFS_ROW_FLAG_LAST);
	refs_put_le16(row + REFS_ROW_VAL_OFF_OFF, REFS_ROW_HDR_SIZE + klen);
	refs_put_le32(row + REFS_ROW_VAL_LEN_OFF, REFS_V1X_REF_SIZE);
	if (klen) {
		refs_put_le64(v, o->leaf[i].hi);
		refs_put_le64(v + 8, OWN_SEP_WORD);
	}
	return refs_pageref_put_v1x(v + klen, &o->leaf[i].ref);
}

/**
 * refs_w1x_own_encode() - write a second root
 * @o: the rows; of level 1 the leaves with the references of their pages
 * @p: gets @len bytes
 * @len: must be @o->len
 * @uncounted: as for refs_w1x_own_decode()
 *
 * Return: 0, or -EINVAL when @len is not the length of @o, or when it has more
 * rows or leaves than the root holds.
 */
int refs_w1x_own_encode(const struct refs_w1x_own *o, u8 *p, u32 len,
			bool uncounted)
{
	u32 space = len - OWN_ROOT_SIZE, ks, off = REFS_V1X_IHDR_SIZE, i, size;
	u32 nidx = o->nleaf ? o->nleaf : o->n, all = 0;
	u8 *h = p + OWN_ROOT_SIZE;
	int ret;

	if (!o->len || len != o->len)
		return -EINVAL;
	if (o->raw) {
		memcpy(p, o->raw, len);
		return 0;
	}
	if (o->nleaf ? o->nleaf > leaves_max(o) : o->n > o->cap)
		return -EINVAL;
	memset(p, 0, len);
	ks = space - 4 * nidx;
	for (i = 0; i < nidx; i++, off += size) {
		u8 *row = h + off;

		refs_put_le32(h + ks + 4 * i, off);
		if (o->nleaf) {
			ret = child_encode(o, i, row, &size);
			if (ret)
				return ret;
			continue;
		}
		size = OWN_ROW_SIZE;
		refs_put_le32(row + REFS_ROW_SIZE_OFF, OWN_ROW_SIZE);
		refs_put_le16(row + REFS_ROW_KEY_OFF_OFF, REFS_ROW_HDR_SIZE);
		refs_put_le16(row + REFS_ROW_KEY_LEN_OFF, OWN_KEY_LEN);
		refs_put_le16(row + REFS_ROW_VAL_OFF_OFF, REFS_ROW_HDR_SIZE);
		refs_put_le32(row + REFS_ROW_VAL_LEN_OFF, OWN_VAL_LEN);
		row_encode(&o->rows[i], row + REFS_ROW_HDR_SIZE, &all);
	}
	for (i = 0; o->nleaf && i < o->n; i++) {
		u8 v[OWN_VAL_LEN];

		row_encode(&o->rows[i], v, &all);
	}
	refs_put_le32(p, OWN_ROOT_SIZE);
	refs_put_le32(p + 0x04, OWN_ROOT_WORD4);
	refs_put_le32(p + 0x08, OWN_ROOT_FLAGS);
	refs_put_le32(p + REFS_IROOT_SCHEMA_OFF, OWN_ROOT_SCHEMA);
	refs_put_le32(p + REFS_V1X_IROOT_SCHEMA2_OFF, OWN_ROOT_SCHEMA);
	refs_put_le64(p + REFS_IROOT_PAGES_BELOW_OFF, o->nleaf);
	refs_put_le64(p + REFS_IROOT_ROW_COUNT_OFF,
		      uncounted && !o->nleaf ? 0 : o->n);
	refs_put_le64(p + OWN_ROOT_BLOCKS_OFF, REFS_W1X_CLUSTER * (u64)o->n);
	refs_put_le64(p + OWN_ROOT_CLEAR_OFF, all);
	refs_put_le32(h, REFS_V1X_IHDR_SIZE);
	refs_put_le32(h + REFS_IHDR_ROWS_END_OFF, off);
	refs_put_le32(h + OWN_IHDR_FREE_OFF, ks - off);
	h[REFS_IHDR_LEVEL_OFF] = !!o->nleaf;
	h[REFS_IHDR_NODE_FLAGS_OFF] = REFS_NODE_ROOT |
				      (o->nleaf ? REFS_NODE_INNER : 0);
	refs_put_le32(h + REFS_IHDR_KIDX_START_OFF, ks);
	refs_put_le32(h + REFS_IHDR_ROW_COUNT_OFF, nidx);
	refs_put_le32(h + REFS_V1X_IHDR_KIDX_END_OFF, space);
	return 0;
}

/* ---- which row is in which leaf ---- */

/* The rows of [@lo, @hi) that stay: their cluster still has a page */
static u32 staying(const struct refs_w1x_own *o, u32 lo, u32 hi)
{
	u32 n = 0;

	for (; lo < hi; lo++)
		n += !o->rows[lo].gone;
	return n;
}

/* A new leaf at @at, up to separator @hi */
static int leaf_add(struct refs_w1x_own *o, u32 at, u64 hi)
{
	struct refs_w1x_oleaf *l;

	if (o->nleaf >= leaves_max(o))
		return -EFBIG;
	l = refs_zalloc((o->nleaf + 1) * sizeof(*l));
	if (!l)
		return -ENOMEM;
	if (o->nleaf) {
		memcpy(l, o->leaf, at * sizeof(*l));
		memcpy(&l[at + 1], &o->leaf[at], (o->nleaf - at) * sizeof(*l));
	}
	l[at].hi = hi;
	l[at].dirty = true;
	refs_free(o->leaf);
	o->leaf = l;
	o->nleaf++;
	return 0;
}

/**
 * refs_w1x_own_plan() - give every row a leaf it fits in
 * @o: the clusters, open
 *
 * Rows that no longer fit the root go to one leaf; a leaf with more rows than
 * a page holds is split: 90 % stay, the rest go to a new one on its right, the
 * separator is the last block of the last row left of it (F-V1X-061). New
 * leaves have no page yet. Nothing happens when all rows fit.
 *
 * Return: 0; -EFBIG when the root can name no more leaves (OQ-32), which
 * refs_w1x_own_room() refuses before a change; or -ENOMEM.
 */
int refs_w1x_own_plan(struct refs_w1x_own *o)
{
	u32 i, lo, hi, k, n;
	int ret;

	if (!o->nleaf) {
		if (staying(o, 0, o->n) <= o->cap)
			return 0;
		ret = leaf_add(o, 0, U64_MAX);
		if (ret)
			return ret;
	}
	for (i = 0; i < o->nleaf; i++) {
		leaf_rows(o, i, &lo, &hi);
		if (staying(o, lo, hi) <= REFS_W1X_OWN_LEAF)
			continue;
		for (k = lo, n = 0; ; k++) {
			n += !o->rows[k].gone;
			if (n == REFS_W1X_OWN_LEFT)
				break;
		}
		/* the new leaf takes the old separator, the old one gets a new */
		ret = leaf_add(o, i + 1, o->leaf[i].hi);
		if (ret)
			return ret;
		o->leaf[i].hi = o->rows[k].start + REFS_W1X_CLUSTER - 1;
		o->leaf[i].dirty = true;
	}
	return 0;
}

/**
 * refs_w1x_own_leaf_void() - does no row of a leaf stay
 * @o: the clusters, open
 * @i: the leaf
 *
 * Return: true when every row of the leaf goes with refs_w1x_own_trim(), or
 * it has none.
 */
bool refs_w1x_own_leaf_void(const struct refs_w1x_own *o, u32 i)
{
	u32 lo, hi;

	leaf_rows(o, i, &lo, &hi);
	return !staying(o, lo, hi);
}

/**
 * refs_w1x_own_leaf_node() - the page of a leaf
 * @o: the clusters, open
 * @i: the leaf
 * @v: geometry of the volume; it must outlive the node
 * @table_id: the table ID on the pages of the table
 * @n: overwritten; released by the caller
 *
 * Return: 0, or the error of refs_wnode_add().
 */
int refs_w1x_own_leaf_node(const struct refs_w1x_own *o, u32 i,
			   const struct refs_vbr *v, u64 table_id,
			   struct refs_wnode *n)
{
	u32 lo, hi, clear = 0;
	int ret;

	ret = refs_wnode_init(n, v, table_id, REFS_W1X_OWN_SCHEMA, 0, false,
			      NULL, 0, refs_cmp_extent_key, NULL);
	if (ret)
		return ret;
	leaf_rows(o, i, &lo, &hi);
	for (; lo < hi && !ret; lo++) {
		u8 val[OWN_VAL_LEN] = {};

		if (o->rows[lo].gone)
			continue;
		row_encode(&o->rows[lo], val, &clear);
		ret = refs_wnode_add(n, val, OWN_KEY_LEN, val, sizeof(val), 0);
	}
	if (ret)
		refs_wnode_release(n);
	return ret;
}

/**
 * refs_w1x_own_prune() - forget the leaves without a page
 * @o: the clusters, open, after the last page has its place
 *
 * They have no rows: what they covered goes to the leaf on the right, the last
 * one ends the table.
 */
void refs_w1x_own_prune(struct refs_w1x_own *o)
{
	u32 i, k = 0;

	for (i = 0; i < o->nleaf; i++)
		if (o->leaf[i].placed)
			o->leaf[k++] = o->leaf[i];
	o->nleaf = k;
	if (k)
		o->leaf[k - 1].hi = U64_MAX;
}

/* The leaves were not read: a bug of the caller, and no change is safe */
static int own_closed(void)
{
	refs_err_ratelimited("second index root of a table: used before its leaves were read");
	return -EINVAL;
}

/**
 * refs_w1x_own_check() - a table's clusters against the allocator (FR-051)
 * @o: the clusters, open
 * @a: the allocator
 *
 * For every table and file whose pages are to move, before the change.
 *
 * Return: 0; or refs_w1x_data_check()'s error: -EROFS when the allocator says
 * that a cluster of the table is free.
 */
int refs_w1x_own_check(const struct refs_w1x_own *o,
		       const struct refs_w1x_alloc *a)
{
	int ret = o->raw ? own_closed() : 0;
	u32 i;

	for (i = 0; i < o->n && !ret; i++)
		ret = refs_w1x_data_check(a, o->rows[i].start / REFS_W1X_CLUSTER,
					  1);
	return ret;
}

/* Clusters for @blocks pages */
static u32 to_clusters(u32 blocks)
{
	return (blocks + REFS_W1X_CLUSTER - 1) / REFS_W1X_CLUSTER;
}

/* The clear blocks in the clusters the table has, and those that are held */
static u32 clear_blocks(const struct refs_w1x_own *o,
			const struct refs_w1x_alloc *a, u32 *held)
{
	u32 i, k, n = 0;

	*held = 0;
	for (i = 0; i < o->n; i++) {
		for (k = 0; k < REFS_W1X_CLUSTER; k++) {
			if (o->rows[i].set & (1U << k))
				continue;
			if (refs_w1x_held(a, o->rows[i].start + k, 1))
				(*held)++;
			else
				n++;
		}
	}
	return n;
}

/*
 * The pages the leaves can still need in this transaction when the table gets
 * @more clusters: each one that did not move yet, and what splits add. @leaves
 * is set to how many there are then
 */
static u32 leaf_pages(const struct refs_w1x_own *o, u32 more, u32 *leaves)
{
	u32 i, lo, hi, n = 0, new = 0;

	if (!o->nleaf) {
		*leaves = 0;
		if (o->n + more > o->cap)
			*leaves = 1 + (o->n + more) / REFS_W1X_OWN_LEFT;
		return *leaves;
	}
	for (i = 0; i < o->nleaf; i++) {
		leaf_rows(o, i, &lo, &hi);
		new += more && hi - lo + more > REFS_W1X_OWN_LEAF;
		n += !o->leaf[i].moved;
	}
	new += more / OWN_LEAF_FREE;
	*leaves = o->nleaf + new;
	return n + new;
}

/**
 * refs_w1x_own_owed() - clusters the end of the transaction can ask for
 * @o: the table's clusters, open and changed in this transaction
 * @a: the allocator
 *
 * The leaves get their places when all other pages have theirs, and a commit
 * that fails there ends the writing of the mount: a change that begins must
 * leave them these clusters.
 *
 * Return: clusters.
 */
u32 refs_w1x_own_owed(const struct refs_w1x_own *o,
		      const struct refs_w1x_alloc *a)
{
	u32 held, leaves, n = clear_blocks(o, a, &held);
	u32 want = leaf_pages(o, 0, &leaves);

	return want > n ? to_clusters(want - n) : 0;
}

/**
 * refs_w1x_own_room() - can the table place more pages
 * @o: the table's clusters, open
 * @a: the allocator
 * @need: pages
 * @owed: clusters other tables of the transaction still need
 *	(refs_w1x_own_owed())
 * @stay: rather wait for blocks that are held than give the table its first
 *	leaf: one that has leaves keeps them
 *
 * Asked before a change of several pages begins: one that is refused a page in
 * the middle would stop the writer for the mount. Pages may use what data has
 * to leave. The leaves of a second root of level 1 count too.
 *
 * Return: 0; -EBUSY when blocks that are held until the next flushed commit
 * may make the room; -ENOSPC when the volume has not enough clear clusters;
 * -EFBIG when the root can name no more leaves (OQ-32).
 */
int refs_w1x_own_room(const struct refs_w1x_own *o,
		      const struct refs_w1x_alloc *a, u32 need, u64 owed,
		      bool stay)
{
	u32 held, leaves, more = 0, was, n, want;
	u64 clear = refs_w1x_free_pages(a);

	if (o->raw)
		return own_closed();
	n = clear_blocks(o, a, &held);
	/* more clusters can split leaves, which need more pages */
	do {
		was = more;
		want = need + leaf_pages(o, more, &leaves);
		if (want > n)
			more = to_clusters(want - n);
	} while (more > was);
	if (!more)
		return 0;
	if (leaves && !o->nleaf && stay && held)
		return -EBUSY;
	if (leaves > leaves_max(o)) {
		if (stay && held)
			return -EBUSY;
		refs_log_ratelimited(REFS_LOG_WARN,
				     "not supported yet: a 1.x table with too many pages (OQ-32)");
		return -EFBIG;
	}
	if (more + owed > clear)
		return refs_hold_clusters(&a->hold) ? -EBUSY : -ENOSPC;
	return refs_w1x_range_room(a, more + owed);
}

/* A clear block of the clusters the table has: 0, -EBUSY for held ones only */
static int take_owned(struct refs_w1x_own *o, struct refs_w1x_alloc *a,
		      bool gone, u64 *block)
{
	int ret = -ENOSPC;
	u32 i, k;

	for (i = 0; i < o->n; i++) {
		struct refs_w1x_orow *r = &o->rows[i];

		if (r->gone && !gone)
			continue;
		for (k = 0; k < REFS_W1X_CLUSTER; k++) {
			if (r->set & (1U << k))
				continue;
			if (refs_w1x_held(a, r->start + k, 1)) {
				ret = -EBUSY;
				continue;
			}
			ret = refs_w1x_data_check(a, r->start / REFS_W1X_CLUSTER,
						  1);
			if (ret)
				return ret;
			r->set |= (u8)(1U << k);
			r->gone = false;
			leaf_mark(o, r->start);
			*block = r->start + k;
			return 0;
		}
	}
	return ret;
}

/**
 * refs_w1x_own_take() - a place for a page of the table (FR-021)
 * @o: the table's clusters, open: those of its root node, or of the file's
 *	record for the pages of a record and of its stream tables
 * @a: the allocator
 * @block: set to the block
 *
 * With leaves a cluster whose last page went is the last choice: its row, and
 * with it perhaps the leaf, can go.
 *
 * Return: 0; -EBUSY when the clear clusters of the volume are held until the
 * next flushed commit; -EROFS when the allocator has the cluster free; or
 * refs_w1x_data_take()'s error. Nothing is changed on an error.
 */
int refs_w1x_own_take(struct refs_w1x_own *o, struct refs_w1x_alloc *a,
		      u64 *block)
{
	u64 cluster;
	u32 i, got;
	int ret;

	if (o->raw)
		return own_closed();
	if (a->poisoned)
		return -EIO;
	ret = take_owned(o, a, !o->nleaf, block);
	if (o->nleaf && (ret == -EBUSY || ret == -ENOSPC))
		ret = take_owned(o, a, true, block);
	if (ret != -EBUSY && ret != -ENOSPC)
		return ret;
	ret = rows_room(o, o->n + 1);
	if (!ret)
		ret = refs_w1x_data_take(a, 1, 1, &cluster, &got);
	if (ret)
		return ret;
	*block = cluster * REFS_W1X_CLUSTER;
	for (i = o->n; i && o->rows[i - 1].start > *block; i--)
		o->rows[i] = o->rows[i - 1];
	o->rows[i] = (struct refs_w1x_orow){ .start = *block, .set = 1 };
	o->n++;
	leaf_mark(o, *block);
	return 0;
}

/**
 * refs_w1x_own_free() - a page of the table is no longer part of it
 * @o: the table's clusters, as for refs_w1x_own_take()
 * @a: the allocator
 * @block: the page
 *
 * The block is held (FR-020). A cluster without a page left leaves the table
 * at refs_w1x_own_trim().
 *
 * Return: 0; -EROFS when the page is not one of the table's pages or its
 * cluster is marked free (FR-051); -EIO or -ENOMEM. Nothing is changed on an error.
 */
int refs_w1x_own_free(struct refs_w1x_own *o, struct refs_w1x_alloc *a,
		      u64 block)
{
	u8 bit = (u8)(1U << (block % REFS_W1X_CLUSTER));
	u32 i;
	int ret;

	if (o->raw)
		return own_closed();
	for (i = 0; i < o->n; i++)
		if (o->rows[i].start == block - block % REFS_W1X_CLUSTER)
			break;
	if (i == o->n || !(o->rows[i].set & bit)) {
		refs_err_ratelimited("block 0x%llx is a page of a table that does not own it",
				     (unsigned long long)block);
		return -EROFS;
	}
	ret = refs_w1x_data_check(a, block / REFS_W1X_CLUSTER, 1);
	if (!ret)
		ret = refs_w1x_hold(a, block, 1);
	if (ret)
		return ret;
	o->rows[i].set &= (u8)~bit;
	o->rows[i].gone = !o->rows[i].set;
	leaf_mark(o, o->rows[i].start);
	return 0;
}

/* Row @i leaves the table, and its cluster becomes free */
static int row_drop(struct refs_w1x_own *o, struct refs_w1x_alloc *a, u32 i)
{
	int ret;

	ret = refs_w1x_data_free(a, o->rows[i].start / REFS_W1X_CLUSTER, 1);
	if (ret)
		return ret;
	memmove(&o->rows[i], &o->rows[i + 1],
		(o->n - i - 1) * sizeof(o->rows[0]));
	o->n--;
	return 0;
}

/**
 * refs_w1x_own_trim() - give back the clusters whose last page went
 * @o: the table's clusters
 * @a: the allocator
 *
 * Called when every page of the table has its place, before the second root
 * is written. A row without a page that was found on disk stays.
 *
 * Return: 0, or refs_w1x_data_free()'s error with the rows so far gone: the
 * caller undoes the allocator and drops @o, or goes back to a copy.
 */
int refs_w1x_own_trim(struct refs_w1x_own *o, struct refs_w1x_alloc *a)
{
	u32 i = 0;
	int ret;

	while (i < o->n) {
		if (!o->rows[i].gone) {
			i++;
			continue;
		}
		ret = row_drop(o, a, i);
		if (ret)
			return ret;
	}
	return 0;
}

/**
 * refs_w1x_own_drop() - the table is deleted: give back all of it
 * @o: the table's clusters; empty on success
 * @a: the allocator
 *
 * Every cluster goes with the pages that are still in it, the ones without a
 * page too. The leaves are pages of the table, so they go as well.
 *
 * Return: 0, or as refs_w1x_own_trim().
 */
int refs_w1x_own_drop(struct refs_w1x_own *o, struct refs_w1x_alloc *a)
{
	int ret = 0;

	if (o->raw)
		return own_closed();
	while (o->n && !ret)
		ret = row_drop(o, a, o->n - 1);
	if (!ret) {
		refs_free(o->leaf);
		o->leaf = NULL;
		o->nleaf = 0;
	}
	return ret;
}
