// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_btree.c - bounded B+ tree walks and lookups (spec 003 FR-051 to
 * FR-054, plan "B+ tree cursor").
 *
 * A walk is depth first in key index order with an explicit stack. It
 * stops with an error when the root is deeper than REFS_MAX_DEPTH, when a
 * child is not exactly one level below its parent, when a page is reached
 * twice, when more pages or rows turn up than the root's counters allow,
 * and when the counters do not match at the end (F-BTREE-023,
 * F-BTREE-024, F-BTREE-029, F-BTREE-058). With a comparator it also checks
 * that leaf keys ascend over the whole tree and that every child lies
 * inside the separators that lead to it, so a full walk (refs-info
 * --check) finds every inconsistent separator. A lookup follows one path and
 * checks key order and separator bounds on the way, so a wrong search
 * rule (F-BTREE-056 is a driver-only rule) gives an error, never a wrong
 * row.
 */
#include "refs_btree.h"
#include "refs_cont.h"
#include "refs_le.h"
#include "refs_util.h"

static int tree_bad(const struct refs_tree *t, const char *what)
{
	refs_err_ratelimited("B+ tree of table 0x%llx: %s",
			     (unsigned long long)t->table_id, what);
	return -REFS_EFSCORRUPTED;
}

/*
 * Visited set: open addressing over the first LCN of each page. It grows
 * with the pages actually visited (at most half full), not with the root's
 * page count, which is on-disk data (review finding 9).
 */
#define VSET_MIN	16

struct vset {
	u64 *slot;
	u32 mask;
	u32 used;
};

static int vset_init(struct vset *s)
{
	s->mask = VSET_MIN - 1;
	s->used = 0;
	s->slot = refs_zalloc(VSET_MIN * sizeof(u64));
	return s->slot ? 0 : -ENOMEM;
}

static void vset_put(u64 *slot, u32 mask, u64 key)
{
	u32 i = (u32)((key * 0x9E3779B97F4A7C15ULL) >> 32) & mask;

	while (slot[i])
		i = (i + 1) & mask;
	slot[i] = key;
}

static int vset_grow(struct vset *s)
{
	u64 size = 2 * ((u64)s->mask + 1);
	u64 *slot;
	u32 i;

	if (size > U32_MAX / sizeof(u64))
		return -ENOMEM;
	slot = refs_zalloc(size * sizeof(u64));
	if (!slot)
		return -ENOMEM;
	for (i = 0; i <= s->mask; i++)
		if (s->slot[i])
			vset_put(slot, size - 1, s->slot[i]);
	refs_free(s->slot);
	s->slot = slot;
	s->mask = size - 1;
	return 0;
}

/* 1 when added, 0 when @lcn was already in the set, or a negative errno */
static int vset_add(struct vset *s, u64 lcn)
{
	u64 key = lcn + 1;	/* 0 marks a free slot */
	u32 i;
	int ret;

	if (!key)
		return 0;
	i = (u32)((key * 0x9E3779B97F4A7C15ULL) >> 32) & s->mask;
	while (s->slot[i]) {
		if (s->slot[i] == key)
			return 0;
		i = (i + 1) & s->mask;
	}
	if (2 * ((u64)s->used + 1) > (u64)s->mask + 1) {
		ret = vset_grow(s);
		if (ret)
			return ret;
		vset_put(s->slot, s->mask, key);
	} else {
		s->slot[i] = key;
	}
	s->used++;
	return 1;
}

/*
 * Child reference of an inner row (F-BTREE-046, F-BTREE-055). Flag 0x0002
 * marks the last row and only it. The last row's key is empty, or exactly
 * the separator above this node (@hi, the parent's separator for it); a
 * key anywhere else, for example in the rightmost node of a level, is
 * refused (F-BTREE-046, F-BTREE-061). The key is never used for searching
 * (F-BTREE-056).
 */
static int inner_child(const struct refs_tree *t, const struct refs_page *pg,
		       u32 i, const struct refs_row *row,
		       const struct refs_row *hi, struct refs_pageref *ref)
{
	bool last = i == pg->nrows - 1;
	u32 ref_size;

	if (last ? row->flags != REFS_ROW_FLAG_LAST : row->flags != 0)
		return tree_bad(t, "inner row flags");
	if (last && row->key_len &&
	    (!hi || hi->key_len != row->key_len ||
	     memcmp(hi->key, row->key, row->key_len)))
		return tree_bad(t, "key of an inner node's last row");
	/* 1.x: the 0x18-byte reference is the whole value (F-V1X-011) */
	ref_size = t->pc->v->v1x ? REFS_V1X_REF_SIZE : REFS_REF_ROW_SIZE;
	if (row->val_len != ref_size ||
	    refs_pageref_parse(row->val, row->val_len, ref_size,
			       t->pc->v->clusters_per_page, ref))
		return tree_bad(t, "inner row reference");
	return 0;
}

/*
 * On every ReFS 3.x volume whose boot sector flag 0x20 is clear (plain
 * 3.4 and older, and 3.1 to 3.4 volumes upgraded to 3.7 or 3.14), a
 * record moved to another folder keeps the pages below it (an embedded
 * table: a multi-level record or a stream table inside one) with the old
 * folder's table ID, and pages written after the move get the new
 * folder's, so one table can mix them (F-REC-008 exception, F-WR-125).
 * ReFS 1.x does the same on every volume (F-V1X-045 (a)). Volumes with the
 * flag set keep the exact check.
 */
static bool any_dir_below_record(const struct refs_tree *t)
{
	const struct refs_vbr *v = t->pc->v;

	if (!t->emb)
		return false;
	return v->v1x || (v->major == 3 && !(v->flags & REFS_VBR_FLAG_LINKS));
}

static unsigned int page_flags(const struct refs_tree *t)
{
	return (t->compact ? REFS_PAGE_COMPACT : 0) |
	       (t->pc->v->v1x ? REFS_PAGE_V1X : 0) |
	       (any_dir_below_record(t) ? REFS_PAGE_ANY_DIR : 0);
}

/*
 * Leaf rows may carry only the flags this feature knows (FR-052); compact
 * rows were checked by the page parser and their flags belong to the
 * stream layer (F-REC-081)
 */
static int leaf_row_ok(const struct refs_tree *t, const struct refs_row *row)
{
	/* 1.x: 0 or 0x8, a hint that is never needed (F-V1X-012) */
	if (t->pc->v->v1x)
		return row->flags & ~REFS_V1X_ROW_FLAG_EMBEDDED ?
		       tree_bad(t, "unknown leaf row flags") : 0;
	if (t->compact && (row->flags & REFS_ROW_FLAG_COMPACT))
		return 0;
	if (row->flags & ~REFS_ROW_FLAG_EMBEDDED)
		return tree_bad(t, "unknown leaf row flags");
	return 0;
}

/*
 * The root: a page, or a node embedded in a row value (F-REC-002), whose
 * "pages below" counts only the MSB+ pages under it (F-BTREE-023)
 */
static int read_root(const struct refs_tree *t, struct refs_page **pg)
{
	const struct refs_vbr *v = t->pc->v;
	int ret;

	if (t->emb) {
		*pg = refs_zalloc(sizeof(**pg));
		if (!*pg)
			return -ENOMEM;
		ret = refs_node_embedded(*pg, t->emb, t->emb_len, t->table_id,
					 page_flags(t));
		if (ret) {
			refs_page_put(*pg);
			*pg = NULL;
			return ret;
		}
	} else {
		ret = refs_page_read(t->pc, t->cmap, t->root, t->table_id,
				     REFS_PAGE_ROOT | page_flags(t), pg);
		if (ret)
			return ret;
	}
	if ((*pg)->level >= REFS_MAX_DEPTH)
		ret = tree_bad(t, "deeper than the limit");
	else if ((*pg)->pages_below >= (v->v1x ? v->v1x_blocks :
					 v->clusters / v->clusters_per_page))
		ret = tree_bad(t, "more pages than the volume holds");
	else if (!(*pg)->level && (*pg)->pages_below)
		ret = tree_bad(t, "leaf root with pages below");
	if (ret) {
		refs_page_put(*pg);
		*pg = NULL;
	}
	return ret;
}

static int check_bounds(const struct refs_tree *t, const struct refs_page *pg,
			const struct refs_row *lo, const struct refs_row *hi);

/*
 * A page that cannot be read (a device EIO, or a checksum that does not
 * match): the volume's hook may let the walk go on without its subtree
 * (spec 056 FR-012); anything else fails the walk
 */
static bool skip_bad(const struct refs_tree *t, const struct refs_pageref *ref,
		     int *ret)
{
	if (!t->pc->bad || (*ret != -EIO && *ret != -REFS_EFSBADCRC))
		return false;
	*ret = t->pc->bad(t->pc->bad_ctx, t->table_id, ref, *ret);
	return !*ret;
}

/*
 * A page on the walk stack with the key range its parent allows: above
 * @lo and at or below @hi (F-BTREE-056), inherited down the tree. The
 * bound rows point into ancestor pages, which stay held while any
 * descendant is on the stack.
 */
struct walk_frame {
	struct refs_page *pg;
	u32 next;
	bool has_lo;
	bool has_hi;
	struct refs_row lo;
	struct refs_row hi;
};

/* Bounds of child @i of the page in @f */
static void child_bounds(const struct walk_frame *f, u32 i,
			 const struct refs_row *row, struct walk_frame *c)
{
	c->has_lo = i > 0 || f->has_lo;
	if (i > 0)
		refs_page_row(f->pg, i - 1, &c->lo);
	else if (f->has_lo)
		c->lo = f->lo;
	c->has_hi = i < f->pg->nrows - 1 || f->has_hi;
	if (i < f->pg->nrows - 1)
		c->hi = *row;
	else if (f->has_hi)
		c->hi = f->hi;
}

static int tree_iter_frames(const struct refs_tree *t, refs_row_fn fn, void *ctx,
			    struct refs_tree_info *info,
			    struct walk_frame *stack)
{
	struct refs_tree_info ti = {};
	struct refs_page *root;
	u8 *last_key = NULL;
	u16 last_len = 0;
	bool have_last = false;
	struct vset vs = {};
	u64 max_pages;
	bool skipped = false;
	int sp = 0, ret;

	ret = read_root(t, &root);
	if (ret && !t->emb && skip_bad(t, t->root, &ret))
		goto out;
	if (ret)
		return ret;
	ti.schema = root->schema;
	ti.root_level = root->level;
	max_pages = root->pages_below + 1;
	/* 1.x does not keep the count (F-V1X-042, F-V1X-034) */
	ti.root_rows = t->pc->v->v1x ? 0 : root->tree_rows;
	ret = vset_init(&vs);
	if (!ret && t->cmp) {
		last_key = refs_zalloc(t->pc->v->page_size);
		if (!last_key)
			ret = -ENOMEM;
	}
	if (!ret && !t->emb) {
		ret = vset_add(&vs, t->root->lcn[0]);
		ret = ret < 0 ? ret : 0;
	}
	if (ret) {
		refs_page_put(root);
		goto out;
	}
	ti.pages = 1;
	memset(stack, 0, REFS_MAX_DEPTH * sizeof(*stack));
	stack[0].pg = root;

	while (sp >= 0) {
		struct walk_frame *f = &stack[sp];
		struct refs_page *pg = f->pg, *child;
		struct refs_pageref ref;
		struct refs_row row;
		u32 i = f->next;

		if (i == pg->nrows) {
			if (pg->level && !pg->nrows) {
				ret = tree_bad(t, "empty inner node");
				break;
			}
			refs_page_put(pg);
			f->pg = NULL;
			sp--;
			continue;
		}
		f->next++;
		refs_page_row(pg, i, &row);

		if (!pg->level) {
			ret = leaf_row_ok(t, &row);
			if (!ret && t->cmp && have_last) {
				int c;

				ret = t->cmp(t->cmp_ctx, last_key, last_len, row.key,
					     row.key_len, &c);
				if (!ret && c >= 0)
					ret = tree_bad(t, "keys not ascending");
			}
			if (ret)
				break;
			ti.rows++;
			if (t->cmp) {
				memcpy(last_key, row.key, row.key_len);
				last_len = row.key_len;
				have_last = true;
			}
			ret = fn(ctx, &row);
			if (ret)
				break;
			continue;
		}

		ret = inner_child(t, pg, i, &row, f->has_hi ? &f->hi : NULL,
				  &ref);
		if (!ret && t->sep && i < pg->nrows - 1)
			ret = t->sep(t->sep_ctx, &row);
		if (ret)
			break;
		ret = vset_add(&vs, ref.lcn[0]);
		if (ret <= 0) {
			if (!ret)
				ret = tree_bad(t, "page reached twice");
			break;
		}
		if (++ti.pages > max_pages) {
			ret = tree_bad(t, "more pages than counted");
			break;
		}
		ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id,
				     page_flags(t), &child);
		if (ret && skip_bad(t, &ref, &ret)) {
			skipped = true;
			continue;
		}
		if (ret)
			break;
		if (child->level != pg->level - 1) {
			refs_page_put(child);
			ret = tree_bad(t, "child level");
			break;
		}
		sp++;
		memset(&stack[sp], 0, sizeof(stack[sp]));
		stack[sp].pg = child;
		child_bounds(f, i, &row, &stack[sp]);
		/* the child lies inside the separators above it (F-BTREE-056) */
		if (t->cmp) {
			struct walk_frame *c = &stack[sp];

			ret = check_bounds(t, child, c->has_lo ? &c->lo : NULL,
					   c->has_hi ? &c->hi : NULL);
			if (ret)
				break;
		}
	}

	for (; sp >= 0; sp--)
		refs_page_put(stack[sp].pg);
	if (ret == REFS_ITER_STOP)
		ret = 0;
	/*
	 * The root's row count is not a bound: Windows leaves it above the
	 * rows (root 11 of Server 2016, 3.4 stream tables, empty files given
	 * EAs on 3.10) and, after Server 2025's failed renames and moves on
	 * an upgraded volume, above or below them (F-BTREE-024, Q-039,
	 * F-WR-125 Q-111), and never checks it. The rows are taken as found;
	 * the walk stays bounded by the pages below (F-BTREE-023), each read
	 * once, and the rows a page holds.
	 */
	else if (!ret && !skipped && ti.pages != max_pages)
		ret = tree_bad(t, "page counter mismatch");
out:
	refs_free(last_key);
	refs_free(vs.slot);
	if (info)
		*info = ti;
	return ret;
}

/**
 * refs_tree_iter() - deliver every leaf row of a tree in key order
 * @t: the tree
 * @fn: called for each leaf row
 * @ctx: passed to @fn
 * @info: filled with the root's schema and the counts; may be NULL
 *
 * With a comparator, the leaf keys must be strictly ascending over the
 * whole tree. When @fn stops the walk, the final counter checks are
 * skipped.
 *
 * Return: 0, @fn's negative return, or a negative errno for the tree.
 */
int refs_tree_iter(const struct refs_tree *t, refs_row_fn fn, void *ctx,
		   struct refs_tree_info *info)
{
	struct walk_frame *stack;
	int ret;

	/* the per-level state off the stack (spec 010 T006) */
	stack = refs_zalloc(REFS_MAX_DEPTH * sizeof(*stack));
	if (!stack)
		return -ENOMEM;
	ret = tree_iter_frames(t, fn, ctx, info, stack);
	refs_free(stack);
	return ret;
}

/* Keys of a page that bound its subtree: all rows except an inner last */
static u32 bound_rows(const struct refs_page *pg)
{
	return pg->level ? pg->nrows - 1 : pg->nrows;
}

/* Key index strictly ascending over the rows that carry keys */
static int check_page_order(const struct refs_tree *t,
			    const struct refs_page *pg)
{
	struct refs_row a, b;
	u32 i, n = bound_rows(pg);
	int c, ret;

	for (i = 1; i < n; i++) {
		refs_page_row(pg, i - 1, &a);
		refs_page_row(pg, i, &b);
		ret = t->cmp(t->cmp_ctx, a.key, a.key_len, b.key, b.key_len, &c);
		if (ret)
			return ret;
		if (c >= 0)
			return tree_bad(t, "keys not ascending in a page");
	}
	return 0;
}

/*
 * The keys of @pg must lie above @lo (when given) and at or below @hi
 * (when given): the separators that led to it (F-BTREE-056).
 */
static int check_bounds(const struct refs_tree *t, const struct refs_page *pg,
			const struct refs_row *lo, const struct refs_row *hi)
{
	struct refs_row r;
	u32 n = bound_rows(pg);
	int c, ret;

	if (!n)
		return 0;
	if (lo) {
		refs_page_row(pg, 0, &r);
		ret = t->cmp(t->cmp_ctx, r.key, r.key_len, lo->key, lo->key_len, &c);
		if (ret)
			return ret;
		if (c <= 0)
			return tree_bad(t, "child key below its separator range");
	}
	if (hi) {
		refs_page_row(pg, n - 1, &r);
		ret = t->cmp(t->cmp_ctx, r.key, r.key_len, hi->key, hi->key_len, &c);
		if (ret)
			return ret;
		if (c > 0)
			return tree_bad(t, "child key above its separator");
	}
	return 0;
}

/* First row in [0, n) whose key is >= @key, or n */
static int lower_bound(const struct refs_tree *t, const struct refs_page *pg,
		       u32 n, const u8 *key, u16 klen, u32 *pos)
{
	u32 lo = 0, hi = n;
	struct refs_row r;
	int c, ret;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		refs_page_row(pg, mid, &r);
		ret = t->cmp(t->cmp_ctx, r.key, r.key_len, key, klen, &c);
		if (ret)
			return ret;
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	*pos = lo;
	return 0;
}

static int tree_lookup_frames(const struct refs_tree *t, const u8 *key, u16 klen,
			      refs_row_fn fn, void *ctx, struct refs_tree_info *info,
			      struct walk_frame *path)
{
	struct refs_tree_info ti = {};
	struct refs_page *child;
	struct refs_row r;
	int ret, c, d = 0;
	u32 pos;

	if (!t->cmp)
		return -EINVAL;
	memset(path, 0, REFS_MAX_DEPTH * sizeof(*path));
	ret = read_root(t, &path[0].pg);
	if (ret)
		return ret;
	ti.schema = path[0].pg->schema;
	ti.root_level = path[0].pg->level;
	ti.pages = 1;

	for (;;) {
		struct walk_frame *f = &path[d];
		struct refs_page *pg = f->pg;
		struct refs_pageref ref;

		ret = check_page_order(t, pg);
		if (ret)
			break;
		if (!pg->level) {
			ret = lower_bound(t, pg, pg->nrows, key, klen, &pos);
			if (ret)
				break;
			ret = -ENOENT;
			if (pos == pg->nrows)
				break;
			refs_page_row(pg, pos, &r);
			if (t->cmp(t->cmp_ctx, r.key, r.key_len, key, klen, &c) || c)
				break;
			ret = leaf_row_ok(t, &r);
			if (!ret) {
				ti.rows = 1;
				ret = fn(ctx, &r);
				if (ret > 0)
					ret = 0;
			}
			break;
		}

		if (!pg->nrows) {
			ret = tree_bad(t, "empty inner node");
			break;
		}
		ret = lower_bound(t, pg, pg->nrows - 1, key, klen, &pos);
		if (ret)
			break;
		refs_page_row(pg, pos, &r);
		ret = inner_child(t, pg, pos, &r, f->has_hi ? &f->hi : NULL,
				  &ref);
		if (ret)
			break;
		ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id,
				     page_flags(t), &child);
		if (ret)
			break;
		ti.pages++;
		d++;
		path[d].pg = child;
		if (child->level != pg->level - 1) {
			ret = tree_bad(t, "child level");
			break;
		}
		/* the child lies inside every separator above it */
		child_bounds(f, pos, &r, &path[d]);
		ret = check_bounds(t, child, path[d].has_lo ? &path[d].lo : NULL,
				   path[d].has_hi ? &path[d].hi : NULL);
		if (ret)
			break;
	}
	for (; d >= 0; d--)
		refs_page_put(path[d].pg);
	if (info)
		*info = ti;
	return ret;
}

/**
 * refs_tree_lookup() - find the leaf row with a given key
 * @t: the tree; needs a comparator
 * @key: the key
 * @klen: its length
 * @fn: called once with the row when it is found
 * @ctx: passed to @fn
 * @info: filled with the root's schema and the pages read; may be NULL
 *
 * Inner nodes: the first row except the last whose key is >= @key,
 * otherwise the last row, whose key is ignored (F-BTREE-056). Every page
 * on the path must be in key order, every child must lie inside all
 * separators above it and be one level lower, and a row is only returned
 * when its key compares equal. A separator that lies
 * about a subtree off the path can make a lookup miss a row (-ENOENT);
 * it never makes it return another row, and a full walk reports it.
 *
 * Return: 0 when found (or @fn's return when it is negative), -ENOENT when
 * not found, or a negative errno for the tree.
 */
int refs_tree_lookup(const struct refs_tree *t, const u8 *key, u16 klen,
		     refs_row_fn fn, void *ctx, struct refs_tree_info *info)
{
	struct walk_frame *path;
	int ret;

	/* the per-level state off the stack (spec 010 T006) */
	path = refs_zalloc(REFS_MAX_DEPTH * sizeof(*path));
	if (!path)
		return -ENOMEM;
	ret = tree_lookup_frames(t, key, klen, fn, ctx, info, path);
	refs_free(path);
	return ret;
}

/* First row of a leaf whose key is > @key, or nrows */
static int upper_bound(const struct refs_tree *t, const struct refs_page *pg,
		       const u8 *key, u16 klen, u32 *pos)
{
	u32 lo = 0, hi = pg->nrows;
	struct refs_row r;
	int c, ret;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		refs_page_row(pg, mid, &r);
		ret = t->cmp(t->cmp_ctx, r.key, r.key_len, key, klen, &c);
		if (ret)
			return ret;
		if (c <= 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	*pos = lo;
	return 0;
}

/*
 * Go from the node at path[*d] to its child @pos, with every check a
 * lookup makes on the way: the inner row, the child's level, its place
 * inside the separators above it and its key order. path[*d].next keeps
 * the child taken.
 */
static int descend(const struct refs_tree *t, struct walk_frame *path, int *d,
		   u32 pos, struct refs_tree_info *ti)
{
	struct walk_frame *f = &path[*d], *c;
	struct refs_page *child;
	struct refs_pageref ref;
	struct refs_row r;
	int ret;

	if (!f->pg->nrows)
		return tree_bad(t, "empty inner node");
	refs_page_row(f->pg, pos, &r);
	ret = inner_child(t, f->pg, pos, &r, f->has_hi ? &f->hi : NULL, &ref);
	if (ret)
		return ret;
	ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id, page_flags(t),
			     &child);
	if (ret)
		return ret;
	ti->pages++;
	f->next = pos;
	c = &path[++*d];
	memset(c, 0, sizeof(*c));
	c->pg = child;
	if (child->level != f->pg->level - 1)
		return tree_bad(t, "child level");
	child_bounds(f, pos, &r, c);
	ret = check_bounds(t, child, c->has_lo ? &c->lo : NULL,
			   c->has_hi ? &c->hi : NULL);
	return ret ? ret : check_page_order(t, child);
}

static int tree_floor_frames(const struct refs_tree *t, const u8 *key, u16 klen,
			     refs_row_fn fn, void *ctx, struct refs_tree_info *info,
			     struct walk_frame *path)
{
	struct refs_tree_info ti = {};
	struct refs_row r;
	int ret, d = 0;
	u32 pos = 0;

	if (!t->cmp)
		return -EINVAL;
	memset(path, 0, REFS_MAX_DEPTH * sizeof(*path));
	ret = read_root(t, &path[0].pg);
	if (ret)
		return ret;
	ti.schema = path[0].pg->schema;
	ti.root_level = path[0].pg->level;
	ti.pages = 1;
	ret = check_page_order(t, path[0].pg);

	/* down the search path (F-BTREE-056) */
	while (!ret && path[d].pg->level) {
		struct refs_page *pg = path[d].pg;

		if (!pg->nrows) {
			ret = tree_bad(t, "empty inner node");
			break;
		}
		ret = lower_bound(t, pg, pg->nrows - 1, key, klen, &pos);
		if (!ret)
			ret = descend(t, path, &d, pos, &ti);
	}
	if (!ret)
		ret = upper_bound(t, path[d].pg, key, klen, &pos);

	/* no row at or below @key here: the last row left of the path */
	while (!ret && !pos) {
		while (d > 0 && !path[d - 1].next) {
			refs_page_put(path[d].pg);
			path[d--].pg = NULL;
		}
		if (!d) {
			ret = -ENOENT;
			break;
		}
		refs_page_put(path[d].pg);
		path[d--].pg = NULL;
		ret = descend(t, path, &d, path[d].next - 1, &ti);
		while (!ret && path[d].pg->level)
			ret = descend(t, path, &d, path[d].pg->nrows - 1, &ti);
		if (!ret)
			pos = path[d].pg->nrows;
	}
	if (!ret) {
		refs_page_row(path[d].pg, pos - 1, &r);
		ret = leaf_row_ok(t, &r);
		if (!ret) {
			ti.rows = 1;
			ret = fn(ctx, &r);
			if (ret > 0)
				ret = 0;
		}
	}
	for (; d >= 0; d--)
		refs_page_put(path[d].pg);
	if (info)
		*info = ti;
	return ret;
}

/**
 * refs_tree_floor() - find the last leaf row whose key is <= a given key
 * @t: the tree; needs a comparator
 * @key: the key
 * @klen: its length
 * @fn: called once with the row when there is one
 * @ctx: passed to @fn
 * @info: filled with the root's schema and the pages read; may be NULL
 *
 * Follows the search rule down (F-BTREE-056). When the leaf reached has
 * no row at or below @key, the row sought is the last one of the subtree
 * left of the path: the walk goes back up to the nearest node where the
 * path did not take the first child and down the rightmost path of its
 * previous child. Every page on the way gets the checks of a lookup. Used
 * to find the extent that covers a VCN (F-REC-075).
 *
 * Return: 0 when found (or @fn's return when it is negative), -ENOENT when
 * every key is above @key, or a negative errno for the tree.
 */
int refs_tree_floor(const struct refs_tree *t, const u8 *key, u16 klen,
		    refs_row_fn fn, void *ctx, struct refs_tree_info *info)
{
	struct walk_frame *path;
	int ret;

	/* the per-level state off the stack (spec 010 T006) */
	path = refs_zalloc(REFS_MAX_DEPTH * sizeof(*path));
	if (!path)
		return -ENOMEM;
	ret = tree_floor_frames(t, key, klen, fn, ctx, info, path);
	refs_free(path);
	return ret;
}

static int tree_next_frames(const struct refs_tree *t, const u8 *key, u16 klen,
			    refs_row_fn fn, void *ctx, struct refs_tree_info *info,
			    struct walk_frame *path)
{
	struct refs_tree_info ti = {};
	struct refs_row r;
	int ret, d = 0;
	u32 pos = 0;

	if (!t->cmp)
		return -EINVAL;
	memset(path, 0, REFS_MAX_DEPTH * sizeof(*path));
	ret = read_root(t, &path[0].pg);
	if (ret)
		return ret;
	ti.schema = path[0].pg->schema;
	ti.root_level = path[0].pg->level;
	ti.pages = 1;
	ret = check_page_order(t, path[0].pg);

	while (!ret && path[d].pg->level) {
		struct refs_page *pg = path[d].pg;

		if (!pg->nrows) {
			ret = tree_bad(t, "empty inner node");
			break;
		}
		ret = lower_bound(t, pg, pg->nrows - 1, key, klen, &pos);
		if (!ret)
			ret = descend(t, path, &d, pos, &ti);
	}
	if (!ret)
		ret = upper_bound(t, path[d].pg, key, klen, &pos);

	/* no row above @key here: the first row right of the path */
	while (!ret && pos == path[d].pg->nrows) {
		while (d > 0 && path[d - 1].next == path[d - 1].pg->nrows - 1) {
			refs_page_put(path[d].pg);
			path[d--].pg = NULL;
		}
		if (!d) {
			ret = -ENOENT;
			break;
		}
		refs_page_put(path[d].pg);
		path[d--].pg = NULL;
		ret = descend(t, path, &d, path[d].next + 1, &ti);
		while (!ret && path[d].pg->level)
			ret = descend(t, path, &d, 0, &ti);
		pos = 0;
	}
	if (!ret) {
		refs_page_row(path[d].pg, pos, &r);
		ret = leaf_row_ok(t, &r);
		if (!ret) {
			ti.rows = 1;
			ret = fn(ctx, &r);
			if (ret > 0)
				ret = 0;
		}
	}
	for (; d >= 0; d--)
		refs_page_put(path[d].pg);
	if (info)
		*info = ti;
	return ret;
}

/**
 * refs_tree_next() - find the first leaf row whose key is > a given key
 * @t: the tree; needs a comparator
 * @key: the key
 * @klen: its length
 * @fn: called once with the row when there is one
 * @ctx: passed to @fn
 * @info: filled with the root's schema and the pages read; may be NULL
 *
 * The mirror of refs_tree_floor(): down the search path (F-BTREE-056);
 * when the leaf reached has no row above @key, the walk goes back up to
 * the nearest node where the path did not take the last child and down
 * the leftmost path of its next child. Used to find where a hole of a
 * stream ends (the next extent, F-REC-069, F-REC-075).
 *
 * Return: 0 when found (or @fn's return when it is negative), -ENOENT when
 * no key is above @key, or a negative errno for the tree.
 */
int refs_tree_next(const struct refs_tree *t, const u8 *key, u16 klen,
		   refs_row_fn fn, void *ctx, struct refs_tree_info *info)
{
	struct walk_frame *path;
	int ret;

	/* the per-level state off the stack (spec 010 T006) */
	path = refs_zalloc(REFS_MAX_DEPTH * sizeof(*path));
	if (!path)
		return -ENOMEM;
	ret = tree_next_frames(t, key, klen, fn, ctx, info, path);
	refs_free(path);
	return ret;
}

static int tree_range_frames(const struct refs_tree *t, refs_key_cmp scmp,
			     const u8 *key, u16 klen, refs_row_fn fn, void *ctx,
			     struct refs_tree_info *info,
			     struct walk_frame *path)
{
	struct refs_tree_info ti = {};
	struct refs_tree s = *t;	/* @t with the order of the search */
	struct refs_row r;
	int ret, c, d = 0;
	u32 pos = 0;

	if (!t->cmp || !scmp)
		return -EINVAL;
	s.cmp = scmp;
	memset(path, 0, REFS_MAX_DEPTH * sizeof(*path));
	ret = read_root(t, &path[0].pg);
	if (ret)
		return ret;
	ti.schema = path[0].pg->schema;
	ti.root_level = path[0].pg->level;
	ti.pages = 1;
	ret = check_page_order(t, path[0].pg);

	/* down to the first place an equal key can have */
	while (!ret && path[d].pg->level) {
		struct refs_page *pg = path[d].pg;

		if (!pg->nrows) {
			ret = tree_bad(t, "empty inner node");
			break;
		}
		ret = lower_bound(&s, pg, pg->nrows - 1, key, klen, &pos);
		if (!ret)
			ret = descend(t, path, &d, pos, &ti);
	}
	if (!ret)
		ret = lower_bound(&s, path[d].pg, path[d].pg->nrows, key, klen,
				  &pos);

	while (!ret) {
		struct walk_frame *f = &path[d];

		for (; pos < f->pg->nrows; pos++) {
			refs_page_row(f->pg, pos, &r);
			ret = scmp(t->cmp_ctx, r.key, r.key_len, key, klen, &c);
			if (ret || c)
				break;
			ret = leaf_row_ok(t, &r);
			if (ret)
				break;
			ti.rows++;
			ret = fn(ctx, &r);
			if (ret)
				break;
		}
		if (ret || pos < f->pg->nrows)
			break;
		/*
		 * The leaf's end. The rows behind it are above the separator,
		 * so equal keys can follow only when that one is equal too:
		 * no other search reads a page more.
		 */
		if (!f->has_hi)
			break;
		ret = scmp(t->cmp_ctx, f->hi.key, f->hi.key_len, key, klen, &c);
		if (ret || c)
			break;
		while (d > 0 && path[d - 1].next == path[d - 1].pg->nrows - 1) {
			refs_page_put(path[d].pg);
			path[d--].pg = NULL;
		}
		if (!d)
			break;
		refs_page_put(path[d].pg);
		path[d--].pg = NULL;
		ret = descend(t, path, &d, path[d].next + 1, &ti);
		while (!ret && path[d].pg->level)
			ret = descend(t, path, &d, 0, &ti);
		pos = 0;
	}
	if (ret > 0)
		ret = 0;
	else if (!ret && !ti.rows)
		ret = -ENOENT;
	for (; d >= 0; d--)
		refs_page_put(path[d].pg);
	if (info)
		*info = ti;
	return ret;
}

/**
 * refs_tree_lookup_range() - find every leaf row equal to a key in a
 *	coarser order
 * @t: the tree; its comparator is the order the tree is kept in
 * @scmp: the order of the search, with the context of @t's comparator: it
 *	must agree with @t's, but may call different keys equal (names that
 *	differ only in case)
 * @key: the key
 * @klen: its length
 * @fn: called for each row equal to @key by @scmp, in the tree's order; may
 *	return REFS_ITER_STOP to end the search
 * @ctx: passed to @fn
 * @info: filled with the root's schema, the pages read and the rows
 *	delivered; may be NULL
 *
 * Only the place of @key is looked for by @scmp. The checks refs_tree_lookup()
 * makes are made here in the tree's own order: by @scmp a separator can equal
 * the first key of the page to its right, which is no damage, and rows equal
 * by @scmp can lie on both sides of it (F-BTREE-061, F-V1X-057). So the
 * search starts at the first row that can be equal and follows the rows over
 * the end of the leaf while the separator there is equal.
 *
 * Return: 0 when a row was found (or @fn's return when it is negative),
 * -ENOENT when there is none, or a negative errno for the tree.
 */
int refs_tree_lookup_range(const struct refs_tree *t, refs_key_cmp scmp,
			   const u8 *key, u16 klen, refs_row_fn fn, void *ctx,
			   struct refs_tree_info *info)
{
	struct walk_frame *path;
	int ret;

	/* the per-level state off the stack (spec 010 T006) */
	path = refs_zalloc(REFS_MAX_DEPTH * sizeof(*path));
	if (!path)
		return -ENOMEM;
	ret = tree_range_frames(t, scmp, key, klen, fn, ctx, info, path);
	refs_free(path);
	return ret;
}

static int tree_path_frames(const struct refs_tree *t, const u8 *key,
			    u16 klen, struct refs_tree_step *steps, u32 max,
			    u32 *depth, bool *found, struct walk_frame *path)
{
	struct refs_tree_info ti = {};
	struct refs_pageref ref;
	int ret, d = 0;
	u32 pos;

	if (!t->cmp)
		return -EINVAL;
	memset(path, 0, REFS_MAX_DEPTH * sizeof(*path));
	memset(&ref, 0, sizeof(ref));
	ret = read_root(t, &path[0].pg);
	if (ret)
		return ret;
	if (!t->emb)
		ref = *t->root;
	ret = check_page_order(t, path[0].pg);

	while (!ret) {
		struct walk_frame *f = &path[d];
		struct refs_page *pg = f->pg;
		struct refs_row r;
		int c;

		if ((u32)d >= max) {
			ret = -ENOSPC;
			break;
		}
		steps[d].ref = ref;
		steps[d].level = pg->level;
		steps[d].nrows = pg->nrows;
		if (!pg->level) {
			ret = lower_bound(t, pg, pg->nrows, key, klen, &pos);
			if (ret)
				break;
			steps[d].pos = pos;
			*found = false;
			if (pos < pg->nrows) {
				refs_page_row(pg, pos, &r);
				ret = t->cmp(t->cmp_ctx, r.key, r.key_len, key,
					     klen, &c);
				if (ret)
					break;
				*found = !c;
			}
			*depth = d + 1;
			break;
		}
		if (!pg->nrows) {
			ret = tree_bad(t, "empty inner node");
			break;
		}
		ret = lower_bound(t, pg, pg->nrows - 1, key, klen, &pos);
		if (ret)
			break;
		steps[d].pos = pos;
		refs_page_row(pg, pos, &r);
		ret = inner_child(t, pg, pos, &r, f->has_hi ? &f->hi : NULL,
				  &ref);
		if (!ret)
			ret = descend(t, path, &d, pos, &ti);
	}
	for (; d >= 0; d--)
		refs_page_put(path[d].pg);
	return ret;
}

/**
 * refs_tree_path() - the path from the root to the leaf a key belongs to
 * @t: the tree; needs a comparator
 * @key: the key
 * @klen: its length
 * @steps: one entry per level, root first, set by the call; at least
 *	REFS_MAX_DEPTH entries unless the caller knows the tree is shallower
 * @max: entries in @steps
 * @depth: set to the number of levels (entries set)
 * @found: set to whether the leaf holds a row with exactly this key
 *
 * The walk of refs_tree_lookup() with all its checks, but it returns where
 * it went instead of a row: for every level the page's reference (all zero
 * for an embedded root), its level and row count, and the row it took
 * (inner node, as in F-BTREE-056) or the first row of the leaf whose key is
 * not below @key (the place an insert goes to, the row an update or delete
 * edits when @found). The walkers themselves are not changed (spec 032
 * T006).
 *
 * Return: 0, -ENOSPC when @max entries are too few, or a negative errno
 * for the tree.
 */
int refs_tree_path(const struct refs_tree *t, const u8 *key, u16 klen,
		   struct refs_tree_step *steps, u32 max, u32 *depth,
		   bool *found)
{
	struct walk_frame *path;
	int ret;

	if (!steps || !depth || !found)
		return -EINVAL;
	/* the per-level state off the stack (spec 010 T006) */
	path = refs_zalloc(REFS_MAX_DEPTH * sizeof(*path));
	if (!path)
		return -ENOMEM;
	ret = tree_path_frames(t, key, klen, steps, max, depth, found, path);
	refs_free(path);
	return ret;
}

/**
 * refs_tree_root() - read and check the root of a tree
 * @t: the tree
 * @pg: set to the root page, released with refs_page_put()
 *
 * The root as every walk reads it: a page or the embedded root of a row
 * value, with the checks on its depth and its counters against the volume
 * (spec 032 uses it to count a tree again).
 *
 * Return: 0, or the reader's error.
 */
int refs_tree_root(const struct refs_tree *t, struct refs_page **pg)
{
	return read_root(t, pg);
}

/**
 * refs_tree_page_flags() - the page flags the reader reads this tree's pages
 *	with
 * @t: the tree
 *
 * Return: REFS_PAGE_COMPACT for a stream table, REFS_PAGE_V1X on 1.x.
 */
unsigned int refs_tree_page_flags(const struct refs_tree *t)
{
	return page_flags(t);
}

/* Row callback wrapper for the second-copy logic */
struct pair_ctx {
	refs_row_fn fn;
	void *ctx;
	refs_key_cmp cmp;
	const void *cmp_ctx;
	u8 *last;
	u16 last_len;
	bool have_last;
	bool delivered;
	bool skipping;
	int fn_ret;
};

static int pair_row(void *ctx, const struct refs_row *row)
{
	struct pair_ctx *pc = ctx;
	int ret, c;

	if (pc->skipping && pc->have_last) {
		ret = pc->cmp(pc->cmp_ctx, row->key, row->key_len, pc->last,
			      pc->last_len,
			      &c);
		if (ret)
			return ret;
		if (c <= 0)
			return 0;	/* already delivered from the first copy */
		pc->skipping = false;
	}
	ret = pc->fn(pc->ctx, row);
	if (ret < 0) {
		pc->fn_ret = ret;
		return ret;
	}
	pc->delivered = true;
	if (pc->last) {
		memcpy(pc->last, row->key, row->key_len);
		pc->last_len = row->key_len;
		pc->have_last = true;
	}
	return ret;
}

static void pair_switch(struct refs_tree_pair *p, int err)
{
	refs_warn("table 0x%llx unreadable (%d), using its copy 0x%llx",
		  (unsigned long long)p->t[0].table_id, err,
		  (unsigned long long)p->t[1].table_id);
	p->first_bad = true;
}

/**
 * refs_pair_iter() - walk a table, falling back to its second copy
 * @p: the pair
 * @fn: called for each leaf row
 * @ctx: passed to @fn
 * @info: as for refs_tree_iter(); describes the copy that completed
 *
 * When the first copy fails part way, the walk restarts on the second copy
 * and skips every row whose key is at or below the last row already
 * delivered, so each row is delivered once (keys strictly ascending,
 * F-BTREE-038). Without a comparator a walk that already delivered rows
 * cannot be resumed and fails.
 *
 * Return: 0, @fn's negative return, or the error of the copy used last.
 */
int refs_pair_iter(struct refs_tree_pair *p, refs_row_fn fn, void *ctx,
		   struct refs_tree_info *info)
{
	struct pair_ctx pc = { .fn = fn, .ctx = ctx, .cmp = p->t[0].cmp,
			       .cmp_ctx = p->t[0].cmp_ctx };
	int ret;

	if (pc.cmp) {
		pc.last = refs_zalloc(p->t[0].pc->v->page_size);
		if (!pc.last)
			return -ENOMEM;
	}
	if (!p->first_bad) {
		ret = refs_tree_iter(&p->t[0], pair_row, &pc, info);
		if (!ret || pc.fn_ret)
			goto out;
		pair_switch(p, ret);
		/* no key to resume after: the second copy would repeat rows */
		if (pc.delivered && !pc.cmp)
			goto out;
	}
	pc.skipping = true;
	ret = refs_tree_iter(&p->t[1], pair_row, &pc, info);
out:
	refs_free(pc.last);
	return ret;
}

/**
 * refs_pair_lookup() - look up a key, falling back to the second copy
 * @p: the pair
 * @key: the key
 * @klen: its length
 * @fn: called once with the row
 * @ctx: passed to @fn
 *
 * Return: as refs_tree_lookup(); a tree error of the first copy makes the
 * lookup retry on the second copy (and marks the first copy bad).
 */
int refs_pair_lookup(struct refs_tree_pair *p, const u8 *key, u16 klen,
		     refs_row_fn fn, void *ctx)
{
	struct pair_ctx pc = { .fn = fn, .ctx = ctx };
	int ret;

	if (!p->first_bad) {
		ret = refs_tree_lookup(&p->t[0], key, klen, pair_row, &pc, NULL);
		if (!ret || ret == -ENOENT || pc.fn_ret)
			return ret;
		pair_switch(p, ret);
	}
	return refs_tree_lookup(&p->t[1], key, klen, pair_row, &pc, NULL);
}

/**
 * refs_cmp_u64_pair() - compare 16-byte keys as two little-endian u64,
 *	first one first (container table, F-CONT-002, F-BTREE-059)
 * @ctx: not used
 * @a: first key
 * @alen: its length (must be 16)
 * @b: second key
 * @blen: its length (must be 16)
 * @res: result
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_cmp_u64_pair(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, int *res)
{
	u64 x, y;

	if (alen != 16 || blen != 16)
		return -REFS_EFSCORRUPTED;
	x = refs_le64(a);
	y = refs_le64(b);
	if (x == y) {
		x = refs_le64(a + 8);
		y = refs_le64(b + 8);
	}
	*res = x < y ? -1 : x > y;
	return 0;
}

/**
 * refs_cmp_obj_key() - compare object table keys as one 128-bit number:
 *	high u64 at +0, then the object ID at +8 (F-OBJ-002, F-BTREE-059)
 * @ctx: not used
 * @a: first key
 * @alen: its length (must be 16)
 * @b: second key
 * @blen: its length (must be 16)
 * @res: result
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_cmp_obj_key(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res)
{
	return refs_cmp_u64_pair(ctx, a, alen, b, blen, res);
}

/**
 * refs_cmp_extent_key() - compare stream-table keys by start VCN
 *	(F-REC-066, F-REC-075, F-BTREE-059)
 * @ctx: not used
 * @a: first key
 * @alen: its length (at least 8: the start VCN, u64 at +0)
 * @b: second key
 * @blen: its length
 * @res: set to <0, 0 or >0
 *
 * Only the start VCN takes part; two extents never start at the same VCN,
 * so the cursor's order checks refuse equal keys in a table.
 *
 * Return: 0, or -REFS_EFSCORRUPTED for a key shorter than 8 bytes.
 */
int refs_cmp_extent_key(const void *ctx, const u8 *a, u16 alen, const u8 *b,
			u16 blen, int *res)
{
	u64 x, y;

	if (alen < 8 || blen < 8)
		return -REFS_EFSCORRUPTED;
	x = refs_le64(a);
	y = refs_le64(b);
	*res = x < y ? -1 : x > y;
	return 0;
}
