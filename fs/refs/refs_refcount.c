// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_refcount.c - the block reference count table (global root 6, table
 * 0x05, schema 0xE0B0, F-CKPT-035), read only to tell which clusters of a
 * file other files share (spec 090: the shared-cluster marker). Reading
 * data never needs it: shared clusters read through the normal path
 * (F-FEAT-020).
 *
 * One row per range of 0x400 clusters that ever held a clone or a
 * deduplicated cluster (F-WR-046): key u64 start (virtual LCN) and u64
 * 0x400; value 2,080 bytes: the key again, two u32, the u32 sum of the
 * entries, then one u16 per cluster from +0x1C holding the number of
 * references - 1. On the 3.14 deduplicated images entries also carry flag
 * bits (0x8000 with the count, 0x4000 never with a count); the count
 * is the low 14 bits, and a cluster is shared exactly when they are not
 * 0 (F-WR-046 "Reference counts, checked", V on 35 images). Layout
 * verified on 3.4, 3.7 and 3.14 only; elsewhere the marker is not
 * offered. Nothing here is used to read data.
 * Callers hold the volume lock, as for every core call.
 */
#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_le.h"
#include "refs_refcount.h"
#include "refs_util.h"
#include "refs_volume.h"

#define RC_ROOT		6		/* F-CKPT-035 */
#define RC_KEY_SIZE	16		/* u64 start, u64 count (F-WR-046) */
#define RC_RANGE	0x400		/* clusters per row, both cluster sizes */
#define RC_ENTRIES_OFF	0x1C		/* one u16 per cluster */
#define RC_VAL_SIZE	2080		/* 0x1C + 0x400 x 2 + 4 */
#define RC_COUNT_MASK	0x3FFF		/* references - 1, whatever the flags */

static u64 rc_min(u64 a, u64 b)
{
	return a < b ? a : b;
}

static u64 rc_max(u64 a, u64 b)
{
	return a > b ? a : b;
}

static void rc_put64(u8 *p, u64 v)
{
	unsigned int i;

	for (i = 0; i < 8; i++)
		p[i] = v >> (8 * i);
}

/* the row found, and the shared clusters of [from, to) it holds */
struct rc_ctx {
	u64 from;
	u64 to;
	u64 shared;
	bool found;
	u64 start;
	int err;
};

static int rc_bad(const char *what)
{
	refs_err_ratelimited("block reference count table (root 6): %s", what);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_refcount_known() - whether the shared-cluster marker can be told
 * @vol: the volume
 *
 * Return: true on ReFS 3.4, 3.7 and 3.14 (F-WR-046).
 */
bool refs_refcount_known(const struct refs_volume *vol)
{
	const struct refs_vbr *v = &vol->vbr;

	return !v->v1x && v->major == 3 &&
	       (v->minor == 4 || v->minor == 7 || v->minor == 14);
}

/* the row pointers are only valid here: count inside the callback */
static int take_row(void *ctx, const struct refs_row *row)
{
	struct rc_ctx *c = ctx;
	u64 lo, hi, i;

	if (row->key_len != RC_KEY_SIZE) {
		c->err = rc_bad("key length");
		return c->err;
	}
	if (refs_le64(row->key + 8) != RC_RANGE) {
		refs_err_ratelimited("block reference count table (root 6): a range of %llu clusters not supported",
				     (unsigned long long)refs_le64(row->key + 8));
		c->err = -EOPNOTSUPP;
		return c->err;
	}
	if (row->val_len != RC_VAL_SIZE ||
	    memcmp(row->val, row->key, RC_KEY_SIZE)) {
		c->err = rc_bad("row value");
		return c->err;
	}
	c->found = true;
	c->start = refs_le64(row->key);
	if (c->start > U64_MAX - RC_RANGE) {
		c->err = rc_bad("row range");
		return c->err;
	}
	lo = rc_max(c->from, c->start);
	hi = rc_min(c->to, c->start + RC_RANGE);
	for (i = lo; i < hi; i++) {
		u16 e = refs_le16(row->val + RC_ENTRIES_OFF + 2 * (i - c->start));

		/* shared exactly when the low 14 bits are not 0 (055 FR-013) */
		if (e & RC_COUNT_MASK)
			c->shared++;
	}
	return REFS_ITER_STOP;
}

/*
 * The row at or below @pos (@next false) or the first above it (true),
 * counting its shared clusters inside [from, to)
 */
static int find_row(struct refs_volume *vol, u64 pos, bool next,
		    struct rc_ctx *c, u64 from, u64 to)
{
	const struct refs_global_root *g = &refs_global_roots[RC_ROOT];
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .root = &vol->ck.roots[RC_ROOT],
			       .table_id = g->table_id,
			       .cmp = refs_cmp_u64_pair };
	struct refs_tree_info info = {};
	u8 key[RC_KEY_SIZE];
	int ret;

	rc_put64(key, pos);
	rc_put64(key + 8, U64_MAX);
	memset(c, 0, sizeof(*c));
	c->from = from;
	c->to = to;
	ret = next ? refs_tree_next(&t, key, sizeof(key), take_row, c, &info) :
		     refs_tree_floor(&t, key, sizeof(key), take_row, c, &info);
	if (c->err)
		return c->err;
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	return info.schema == g->schema ? 0 : rc_bad("schema");
}

/**
 * refs_refcount_shared() - clusters of a virtual range that more than one
 *	file names
 * @vol: the volume
 * @vlcn: first virtual LCN of the range
 * @count: clusters in the range
 * @shared: set to the number of shared clusters in the range
 *
 * Only the rows that overlap the range are read: the row at or below each
 * position, then the next row above it (no alignment of the rows is
 * assumed).
 *
 * Return: 0, -EOPNOTSUPP on a version without a verified layout or a row
 * of another form, or a negative errno for the table.
 */
int refs_refcount_shared(struct refs_volume *vol, u64 vlcn, u64 count,
			 u64 *shared)
{
	u64 end, pos = vlcn;
	struct rc_ctx c;
	int ret;

	*shared = 0;
	if (!refs_refcount_known(vol))
		return -EOPNOTSUPP;
	if (!count)
		return 0;
	if (vlcn > U64_MAX - count)
		return -EINVAL;
	end = vlcn + count;
	while (pos < end) {
		ret = find_row(vol, pos, false, &c, pos, end);
		if (ret)
			goto fail;
		if (c.found && pos - c.start < RC_RANGE) {
			*shared += c.shared;
			pos = rc_min(end, c.start + RC_RANGE);
			continue;
		}
		/* no row holds @pos: skip to the next row, if it is in range */
		ret = find_row(vol, pos, true, &c, 0, 0);
		if (ret)
			goto fail;
		if (!c.found || c.start >= end)
			break;
		pos = c.start;
	}
	return 0;
fail:
	*shared = 0;	/* nothing counted on an error */
	return ret;
}
