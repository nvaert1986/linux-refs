// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wchk.c - test-only helpers of the B+ tree writer tests (spec 032
 * T015): the structure checks of F-BTREE-062 in their strict form, written
 * from the fact list, not from the page reader, and the synthetic volume
 * the hand-built trees of the tests live on. Test data is invented.
 */
#include "../refs_le.h"
#include "../refs_util.h"
#include "refs_wchk.h"

#define WNODE_TID	0x22	/* a real-addressed table: no container map */

/* Row states of the tiling walk */
#define ST_NONE	0
#define ST_LIVE	1
#define ST_DEAD	2
#define ST_SEEN	3

static int bad(const char **why, const char *what)
{
	if (why)
		*why = what;
	return -REFS_EFSCORRUPTED;
}

/* The first u64 of a row's key: of a compact row the u64 at +0x0C */
static u64 key_u64(const u8 *row)
{
	if (refs_le16(row + REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_COMPACT)
		return refs_le64(row + REFS_CROW_KEY_OFF);
	if (refs_le16(row + REFS_ROW_KEY_LEN_OFF) < 8)
		return 0;
	return refs_le64(row + refs_le16(row + REFS_ROW_KEY_OFF_OFF));
}

/*
 * Walks the row area: every row leads to the next, key and value lie in the
 * row. @state gets one byte per 8 bytes of the area.
 */
static int walk_area(const u8 *h, u32 rs, u32 re, u8 *state, u32 *live,
		     u32 *dead_bytes, const char **why)
{
	u32 off = rs;

	*live = 0;
	*dead_bytes = 0;
	while (off < re) {
		u32 size, flags, ko, kl, vo, vl;

		if (re - off < REFS_ROW_HDR_SIZE)
			return bad(why, "row area does not tile");
		flags = refs_le16(h + off + REFS_ROW_FLAGS_OFF);
		size = refs_le32(h + off + REFS_ROW_SIZE_OFF);
		/*
		 * a compact row: its length at +0x0A, its place in the tiling
		 * that length rounded up to 8 (offsets are multiples of 8,
		 * F-BTREE-062)
		 */
		if (flags & REFS_ROW_FLAG_COMPACT)
			size = (refs_le16(h + off + REFS_CROW_LEN_OFF) + 7) & ~7U;
		if (size < REFS_ROW_HDR_SIZE || size % 8 || size > re - off)
			return bad(why, "row size");
		if (!(flags & REFS_ROW_FLAG_COMPACT)) {
			ko = refs_le16(h + off + REFS_ROW_KEY_OFF_OFF);
			kl = refs_le16(h + off + REFS_ROW_KEY_LEN_OFF);
			vo = refs_le16(h + off + REFS_ROW_VAL_OFF_OFF);
			vl = refs_le32(h + off + REFS_ROW_VAL_LEN_OFF);
			if (!refs_in_bounds(size, ko, kl) ||
			    !refs_in_bounds(size, vo, vl))
				return bad(why, "key or value outside the row");
		}
		if (flags & 0x4) {
			state[off / 8] = ST_DEAD;
			*dead_bytes += size;
		} else {
			state[off / 8] = ST_LIVE;
			(*live)++;
		}
		off += size;
	}
	return 0;
}

/*
 * The layout of one live row (F-BTREE-066, F-BTREE-067): key at 0x10; in a
 * keyed leaf the value at 0x10 too; in an inner node and in an ordinary leaf
 * row the value at the next multiple of 8 behind the key; on 3.7 and 3.14
 * the name rows of records (0x39) with the value inside the key at 0x18;
 * the row size is a multiple of 8 that holds exactly the key and value.
 */
static int check_form(const u8 *r, bool inner, bool keyed, bool record,
		      u8 minor, const char **why)
{
	u32 size = refs_le32(r + REFS_ROW_SIZE_OFF);
	u32 ko = refs_le16(r + REFS_ROW_KEY_OFF_OFF);
	u32 kl = refs_le16(r + REFS_ROW_KEY_LEN_OFF);
	u32 vo = refs_le16(r + REFS_ROW_VAL_OFF_OFF);
	u32 vl = refs_le32(r + REFS_ROW_VAL_LEN_OFF);
	u32 plain = (REFS_ROW_HDR_SIZE + kl + 7) & ~7U;

	if (refs_le16(r + REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_COMPACT)
		return 0;
	if (ko != REFS_ROW_HDR_SIZE)
		return bad(why, "key offset");
	if (!inner && keyed) {
		if (vo != REFS_ROW_HDR_SIZE ||
		    size != ((REFS_ROW_HDR_SIZE + vl + 7) & ~7U))
			return bad(why, "keyed row form");
		return 0;
	}
	if (vo == plain) {
		if (size != ((vo + vl + 7) & ~7U))
			return bad(why, "row size");
		return 0;
	}
	if (!inner && record && minor >= 7 && vo == 0x18 && vl + 8 == kl &&
	    size == plain)
		return 0;
	return bad(why, "value offset");
}

/**
 * refs_wchk_page() - the strict structure checks of F-BTREE-062 on a page
 * @pg: a page the reader parsed; its bytes are read again here
 * @v: geometry of the volume
 * @schema: schema ID of the table (the index root names it, a child page
 *	does not)
 * @flags: WCHK_PLAIN, WCHK_PROP2, WCHK_FORMS: what else to check
 * @cmp: key order of the table, or NULL to skip the order check
 * @cmp_ctx: passed to @cmp
 * @why: set to what failed; may be NULL
 *
 * The bounds of F-BTREE-037, the rows tiling the row area exactly, free
 * space equal to the gap plus the dead bytes, the live rows equal to the
 * row count, the key index naming every live row once with a row start,
 * one 0x2 row in an inner node that the last key index entry names (none in
 * a leaf), and 0x28 to 0x48 byte references with the volume's checksum type
 * as inner values. With WCHK_PLAIN: high key index bits 0xFFFF and base key
 * 0 when node flag 0x08 is clear (F-WR-077, F-BTREE-038), and with it the
 * delta form of F-BTREE-060 (high bits plus the base key equal the key's
 * first u64, the last entry of an inner node 0xFFFF); with WCHK_PROP2 node
 * flag 0x04 set exactly for the schemas that ask for it; with WCHK_FORMS
 * the row layout above.
 *
 * Return: 0, or -REFS_EFSCORRUPTED.
 */
int refs_wchk_page(const struct refs_page *pg, const struct refs_vbr *v,
		   u32 schema, unsigned int flags, refs_key_cmp cmp,
		   const void *cmp_ctx, const char **why)
{
	const u8 *h = pg->data + pg->ihdr;
	u32 space = pg->size - pg->ihdr;
	u32 rs = refs_le32(h + REFS_IHDR_ROWS_START_OFF);
	u32 re = refs_le32(h + REFS_IHDR_ROWS_END_OFF);
	u32 free = refs_le32(h + 0x08);
	u32 ks = refs_le32(h + REFS_IHDR_KIDX_START_OFF);
	u32 nrows = refs_le32(h + REFS_IHDR_ROW_COUNT_OFF);
	u32 ke = refs_le32(h + REFS_IHDR_KIDX_END_OFF);
	u8 nf = h[REFS_IHDR_NODE_FLAGS_OFF];
	bool inner = h[REFS_IHDR_LEVEL_OFF] != 0;
	bool keyed = !inner && refs_wpage_schema_keyed(schema);
	bool record = schema == 0x1C0 || schema == 0x1D0 || schema == 0x1E0 ||
		      schema == 0x1F0;
	u32 live, dead, i, lasts = 0, bounded;
	u8 *state;
	int ret = 0;

	if (rs < REFS_IHDR_SIZE || rs % 8 || rs > re || re > ks || ks > ke ||
	    ke > space || re % 8)
		return bad(why, "bounds");
	if ((u64)ke - ks < 4ULL * nrows)
		return bad(why, "key index too small");
	if (!!(nf & REFS_NODE_INNER) != inner)
		return bad(why, "node flag inner and level");
	if ((flags & WCHK_PLAIN) && !(nf & 0x08) && refs_le64(h + 0x18))
		return bad(why, "base key in a plain node");
	if ((flags & WCHK_PROP2) &&
	    !!(nf & 0x04) != !!(refs_wpage_schema_flags(schema) & 0x04))
		return bad(why, "node flag 0x04 against the schema");
	state = refs_zalloc(re / 8 + 1);
	if (!state)
		return -ENOMEM;
	ret = walk_area(h, rs, re, state, &live, &dead, why);
	if (ret)
		goto out;
	if (free != (ks - re) + dead) {
		ret = bad(why, "free space");
		goto out;
	}
	if (live != nrows) {
		ret = bad(why, "live rows and row count");
		goto out;
	}
	for (i = 0; i < nrows; i++) {
		u32 ent = refs_le32(h + ks + 4 * i);
		u32 off = ent & 0xFFFF;

		if (off % 8 || off < rs || off >= re || state[off / 8] != ST_LIVE) {
			ret = bad(why, "key index entry");
			goto out;
		}
		if ((flags & WCHK_PLAIN) &&
		    (!(nf & 0x08) || (inner && i == nrows - 1) ?
		     (ent >> 16) != 0xFFFF :
		     key_u64(h + off) - refs_le64(h + 0x18) != (ent >> 16))) {
			ret = bad(why, "high bits of a key index entry");
			goto out;
		}
		if ((flags & WCHK_FORMS) &&
		    check_form(h + off, inner, keyed, record, v->minor, why)) {
			ret = -REFS_EFSCORRUPTED;
			goto out;
		}
		state[off / 8] = ST_SEEN;
		if (refs_le16(h + off + REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_LAST) {
			lasts++;
			if (!inner || i != nrows - 1) {
				ret = bad(why, "0x2 row not last in an inner node");
				goto out;
			}
		}
	}
	if (inner && lasts != 1) {
		ret = bad(why, "inner node without its last row");
		goto out;
	}
	bounded = inner ? nrows - 1 : nrows;
	for (i = 0; i < nrows; i++) {
		struct refs_row row, prev;
		struct refs_pageref ref;
		int c;

		refs_page_row(pg, i, &row);
		if (inner) {
			if (row.val_len < 0x28 || row.val_len > 0x48 ||
			    refs_pageref_parse(row.val, row.val_len, row.val_len,
					       v->clusters_per_page,
					       &ref) ||
			    ref.csum_type != refs_wr_page_csum_type()) {
				ret = bad(why, "inner row value");
				goto out;
			}
		}
		if (cmp && i && i < bounded) {
			refs_page_row(pg, i - 1, &prev);
			if (cmp(cmp_ctx, prev.key, prev.key_len, row.key,
				row.key_len, &c) || c >= 0) {
				ret = bad(why, "key index not in key order");
				goto out;
			}
		}
	}
out:
	refs_free(state);
	return ret;
}

/* A separator the keys below must stay above (lo) and at or under (hi) */
struct wbound {
	const u8 *key;
	u16 len;
	bool set;
};

static int bound_ok(const struct refs_tree *t, const u8 *key, u16 klen,
		    const struct wbound *lo, const struct wbound *hi,
		    const char **why)
{
	int c;

	if (!t->cmp)
		return 0;
	if (lo->set && (t->cmp(t->cmp_ctx, key, klen, lo->key, lo->len, &c) ||
			c <= 0))
		return bad(why, "key not above its lower separator");
	if (hi->set && (t->cmp(t->cmp_ctx, key, klen, hi->key, hi->len, &c) ||
			c > 0))
		return bad(why, "key above its upper separator");
	return 0;
}

static int chk_below(const struct refs_tree *t, u32 schema, unsigned int fl,
		     const struct refs_page *pg, u32 depth,
		     const struct wbound *lo, const struct wbound *hi,
		     u32 *pages, const char **why)
{
	u32 i, cpp = t->pc->v->clusters_per_page;
	int ret;

	ret = refs_wchk_page(pg, t->pc->v, schema, fl, t->cmp, t->cmp_ctx, why);
	if (ret)
		return ret;
	if (!pg->level) {
		struct refs_row first, last;

		if (!pg->nrows)
			return 0;
		refs_page_row(pg, 0, &first);
		refs_page_row(pg, pg->nrows - 1, &last);
		ret = bound_ok(t, first.key, first.key_len, lo, hi, why);
		return ret ? ret : bound_ok(t, last.key, last.key_len, lo, hi, why);
	}
	if (depth >= REFS_MAX_DEPTH)
		return bad(why, "too deep");
	for (i = 0; i < pg->nrows && !ret; i++) {
		struct refs_pageref ref;
		struct refs_page *child;
		struct refs_row row, prev;
		struct wbound clo = *lo, chi = *hi;
		bool last = i == pg->nrows - 1;

		refs_page_row(pg, i, &row);
		if (i) {
			refs_page_row(pg, i - 1, &prev);
			clo.key = prev.key;
			clo.len = prev.key_len;
			clo.set = true;
		}
		if (last) {
			/* its key is empty or the separator above this node */
			if (row.key_len &&
			    (!hi->set || hi->len != row.key_len ||
			     memcmp(hi->key, row.key, row.key_len)))
				return bad(why, "key of an inner node's last row");
		} else {
			ret = bound_ok(t, row.key, row.key_len, lo, hi, why);
			if (ret)
				return ret;
			chi.key = row.key;
			chi.len = row.key_len;
			chi.set = true;
		}
		ret = refs_pageref_parse(row.val, row.val_len, REFS_REF_ROW_SIZE,
					 cpp, &ref);
		if (!ret)
			ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id,
					     refs_tree_page_flags(t), &child);
		if (ret)
			return ret;
		(*pages)++;
		if (child->level != pg->level - 1)
			ret = bad(why, "child level");
		else
			ret = chk_below(t, schema, fl, child, depth + 1, &clo,
					&chi, pages, why);
		refs_page_put(child);
	}
	return ret;
}

/**
 * refs_wchk_tree() - run refs_wchk_page() on every page of a tree
 * @t: the tree
 * @flags: as for refs_wchk_page()
 * @pages: set to the pages checked, the root included
 * @why: set to what failed; may be NULL
 *
 * Also the levels of the children (one below their parent), the keys of
 * every page against the separators above it, and the key of an inner
 * node's last row (empty or the parent's separator, F-BTREE-046).
 *
 * Return: 0, -REFS_EFSCORRUPTED, or the reader's error.
 */
int refs_wchk_tree(const struct refs_tree *t, unsigned int flags, u32 *pages,
		   const char **why)
{
	struct refs_page *root = NULL;
	struct wbound none = {};
	int ret;

	ret = refs_tree_root(t, &root);
	if (ret)
		return ret;
	*pages = 1;
	ret = chk_below(t, root->schema, flags, root, 0, &none, &none, pages,
			why);
	refs_page_put(root);
	return ret;
}

/**
 * wvol_open() - a synthetic volume for hand-built pages
 * @test: the test
 * @bp: the builder layout (3.4, 3.7 or 3.14, either cluster size)
 * @w: set up; release with wvol_close()
 */
void wvol_open(struct kunit *test, const struct refs_bparams *bp,
	       struct wvol *w)
{
	struct refs_dev *dev = NULL;
	u8 sec[REFS_VBR_SECTOR_SIZE];

	memset(w, 0, sizeof(*w));
	w->bp = bp;
	KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_overlay_create(dev, &w->ov), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(w->ov, 0, sec, sizeof(sec)), 0);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), w->ov->size,
					     false, &w->v), 0);
	KUNIT_ASSERT_EQ(test, refs_supb_read(w->ov, &w->v, &w->sb), 0);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(w->ov, &w->v, &w->sb, &w->ck), 0);
	w->pc.dev = w->ov;
	w->pc.v = &w->v;
	w->pc.volsig = w->sb.volsig;
}

/**
 * wvol_close() - release a volume from wvol_open()
 * @w: the volume
 */
void wvol_close(struct wvol *w)
{
	refs_dev_put(w->ov);
}

/**
 * wvol_lcn() - the real LCN of page slot @slot
 * @w: the volume
 * @slot: 0 and up; the slots follow the builder's own pages
 *
 * Return: the first cluster of the slot's page.
 */
u64 wvol_lcn(const struct wvol *w, u32 slot)
{
	return 40 + (u64)slot * w->v.clusters_per_page;
}

/**
 * wvol_put() - build a page from a node and put it in a slot
 * @test: the test
 * @w: the volume
 * @n: the node; a table with real LCNs (table 0x22)
 * @slot: the page slot (see wvol_lcn())
 * @pages_below: root counters to write, or NULL for the node's own
 * @tree_rows: likewise
 * @ref: set to the page's reference
 *
 * The page is made by the page builder from the node's rows, sealed and
 * written to the overlay, where the readers find it.
 */
void wvol_put(struct kunit *test, struct wvol *w, const struct refs_wnode *n,
	      u32 slot, const u64 *pages_below, const u64 *tree_rows,
	      struct refs_pageref *ref)
{
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 j;

	for (j = 0; j < w->v.clusters_per_page; j++)
		lcns[j] = wvol_lcn(w, slot) + j;
	KUNIT_ASSERT_TRUE(test, lcns[w->v.clusters_per_page - 1] < w->v.clusters);
	refs_wnode_args(n, &a);
	a.volsig = w->sb.volsig;
	a.clock = 0x77;
	a.lcns = lcns;
	if (pages_below)
		a.pages_below = *pages_below;
	if (tree_rows)
		a.tree_rows = *tree_rows;
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_emit(n, &pg), 0);
	KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
	KUNIT_ASSERT_EQ(test, refs_overlay_patch(w->ov, lcns[0] *
						 w->bp->cluster_size, pg.data,
						 pg.size), 0);
	*ref = pg.ref;
	refs_wpage_free(&pg);
}

/**
 * wvol_tree() - the reader's view of a tree on the volume
 * @w: the volume
 * @table_id: the table; real-addressed, so no container map
 * @cmp: key order
 * @root: reference to the root page
 * @t: filled
 */
void wvol_tree(const struct wvol *w, u64 table_id, refs_key_cmp cmp,
	       const struct refs_pageref *root, struct refs_tree *t)
{
	memset(t, 0, sizeof(*t));
	t->pc = &w->pc;
	t->root = root;
	t->table_id = table_id;
	t->cmp = cmp;
}
