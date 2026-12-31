/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_page.h - reading and checking B+ tree pages (docs/format/btree.md,
 * spec 003 FR-042, FR-050, FR-051).
 */
#ifndef REFS_PAGE_H
#define REFS_PAGE_H

#include "refs_pcache.h"
#include "refs_ref.h"
#include "refs_vbr.h"

struct refs_cmap;
struct refs_page;

/*
 * Called for every page refs_page_read() delivers (checked), with the
 * page's real LCNs (one per cluster of the page); set by the strict checker
 * (spec 029) and while the writer of 1.x loads its allocator
 * (refs_w1x_alloc_load())
 */
typedef void (*refs_page_seen_fn)(void *ctx, const u64 *lcns, u32 nlcns,
				  const struct refs_page *pg);

/**
 * struct refs_pctx - what page reading needs from the volume
 * @dev: the volume device
 * @v: geometry
 * @volsig: volume signature from the superblock (F-SUPB-007)
 * @cops: the verified-page cache's operations, or NULL (spec 012)
 * @cache: the volume's cache from @cops->create()
 * @seen: page observer, or NULL (spec 029)
 * @seen_ctx: its context
 * @copies: views of the mirror's copies for a failed page (spec 056
 *	FR-023), or NULL
 * @bad: asked by refs_tree_iter() when a page of a tree cannot be read
 *	(spec 056 FR-012), or NULL
 * @bad_ctx: its context
 * @dmg: the directories a write may not touch (spec 056 FR-012), or NULL;
 *	owned by the volume
 */
struct refs_copies;

/*
 * A page of table @table_id, named by @ref, failed with @err (-EIO or
 * -REFS_EFSBADCRC): return 0 to walk on without the page's subtree, or
 * a negative errno to fail the walk with
 */
typedef int (*refs_page_bad_fn)(void *ctx, u64 table_id,
				const struct refs_pageref *ref, int err);

/**
 * struct refs_dmg - directories below an unreadable directory page
 * @ids: the directories' IDs, each once
 * @n: entries used
 * @cap: entries allocated
 */
struct refs_dmg {
	u64 *ids;
	u32 n;
	u32 cap;
};

struct refs_pctx {
	struct refs_dev *dev;
	const struct refs_vbr *v;
	u32 volsig;
	const struct refs_pcache_ops *cops;
	void *cache;
	refs_page_seen_fn seen;
	void *seen_ctx;
	struct refs_copies *copies;
	refs_page_bad_fn bad;
	void *bad_ctx;
	struct refs_dmg *dmg;
};

/*
 * refs_dmg_blocked() - is directory @id one a write may not touch (spec
 * 056 FR-012): it has a page that cannot be read, or lies below one that
 * has
 */
static inline bool refs_dmg_blocked(const struct refs_pctx *pc, u64 id)
{
	u32 i;

	if (!pc || !pc->dmg)
		return false;
	for (i = 0; i < pc->dmg->n; i++)
		if (pc->dmg->ids[i] == id)
			return true;
	return false;
}

/**
 * struct refs_page - a checked B+ tree page
 * @data: the page bytes
 * @size: page size
 * @table_id: table ID from the header (F-BTREE-008)
 * @root: the page is a root page with an index root (F-BTREE-014)
 * @schema: schema ID from the index root (F-BTREE-020), root only
 * @pages_below: pages in the tree minus one (F-BTREE-023), root only
 * @tree_rows: leaf rows in the whole tree (F-BTREE-024), root only
 * @ihdr: offset of the index header in the page
 * @level: 0 for a leaf (F-BTREE-029)
 * @node_flags: node flags (F-BTREE-030)
 * @nrows: number of live rows (F-BTREE-033)
 * @kidx: offset of the key index in the page (F-BTREE-032)
 * @compact: compact rows (F-BTREE-049) were allowed when the page was
 *	checked
 * @borrowed: @data belongs to the caller (an embedded root inside a row
 *	value); refs_page_put() frees only the structure
 * @cops: with @cref: the cache @data belongs to
 * @cache: that cache
 * @cref: the cache's reference to @data (read-only), or NULL
 * @v1x: a ReFS 1.x page (spec 016): 0x30-byte header, 0x20-byte index
 *	header, full u32 key index entries (F-V1X-005, F-V1X-011, F-V1X-034)
 */
struct refs_page {
	u8 *data;
	u32 size;
	u64 table_id;
	bool root;
	u32 schema;
	u64 pages_below;
	u64 tree_rows;
	u32 ihdr;
	u8 level;
	u8 node_flags;
	u32 nrows;
	u32 kidx;
	bool compact;
	bool borrowed;
	const struct refs_pcache_ops *cops;
	void *cache;
	void *cref;
	bool v1x;
};

/* Flags of refs_page_parse() and refs_page_read() */
#define REFS_PAGE_ROOT		0x1	/* the page is the root of its tree */
#define REFS_PAGE_COMPACT	0x2	/* compact rows allowed in a leaf */
#define REFS_PAGE_V1X		0x4	/* a ReFS 1.x page (spec 016) */
/*
 * a page below a record on a volume with boot sector flag 0x20 clear or on
 * ReFS 1.x: any directory's table ID is accepted (F-REC-008 exception,
 * F-WR-125, F-V1X-045 (a))
 */
#define REFS_PAGE_ANY_DIR	0x8
/* directory object IDs: the root and the others (F-OBJ-022, F-OBJ-023) */
#define REFS_PAGE_ROOT_DIR_ID	0x600
#define REFS_PAGE_FIRST_DIR_ID	0x701

/**
 * struct refs_row - one live row of a page; the pointers point into the
 *	page and are valid while the page is held
 * @key: key bytes (F-BTREE-040, F-BTREE-041)
 * @key_len: key length
 * @val: value bytes (F-BTREE-043, F-BTREE-044)
 * @val_len: value length
 * @flags: row flags (F-BTREE-042)
 */
struct refs_row {
	const u8 *key;
	u16 key_len;
	const u8 *val;
	u32 val_len;
	u16 flags;
};

/**
 * struct refs_iroot - fields of a checked index root
 * @ihdr_off: offset of the index header from the index root (F-BTREE-016)
 * @fixed: fixed size (F-BTREE-017)
 * @schema: schema ID (F-BTREE-020)
 * @pages_below: pages in the tree minus one (F-BTREE-023)
 * @tree_rows: leaf rows in the tree (F-BTREE-024)
 */
struct refs_iroot {
	u32 ihdr_off;
	u16 fixed;
	u32 schema;
	u64 pages_below;
	u64 tree_rows;
};

int refs_iroot_parse(const u8 *ir, u32 avail, struct refs_iroot *out);
int refs_iroot_parse_ex(const u8 *ir, u32 avail, bool v1x,
			struct refs_iroot *out);
int refs_page_parse(struct refs_page *pg, const u64 *lcns, u32 volsig,
		    u64 table_id, unsigned int flags);
int refs_page_read(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		   const struct refs_pageref *ref, u64 table_id,
		   unsigned int flags, struct refs_page **out);
int refs_node_embedded(struct refs_page *pg, const u8 *val, u32 len,
		       u64 table_id, unsigned int flags);
void refs_page_put(struct refs_page *pg);
void refs_page_row(const struct refs_page *pg, u32 i, struct refs_row *row);

#endif /* REFS_PAGE_H */
