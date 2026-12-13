// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_rovl.c - the overlay device of a log replay (spec 041 FR-030, T013):
 * a writable struct refs_dev over a base device that keeps every block
 * written to it in memory and serves reads of those blocks; every other
 * read goes to the base. The base is never written through it. The
 * replay's write transaction (030) commits into it; R1 then reads the
 * volume through it, a read-write replay writes its blocks to the volume
 * in Windows' order (refs_rwrite.c).
 *
 * Blocks of 4 KiB (the smallest cluster), kept in an array sorted by
 * offset; a write of part of a block reads the rest from the base first.
 * The bytes held are bounded (FR-022): a write that would pass the bound
 * fails with -EFBIG and changes nothing.
 */
#include "refs_replay.h"
#include "refs_util.h"

#define ROVL_BLK	4096ULL

struct rovl_blk {
	u64 off;
	u8 *data;
};

struct rovl {
	struct refs_dev *base;
	bool own_base;
	u64 limit;
	struct rovl_blk *b;
	u32 n;
	u32 cap;
	u32 flushes;
};

/* the index of the block at @off, or where it would go */
static u32 find(const struct rovl *o, u64 off, bool *found)
{
	u32 lo = 0, hi = o->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (o->b[mid].off < off)
			lo = mid + 1;
		else
			hi = mid;
	}
	*found = lo < o->n && o->b[lo].off == off;
	return lo;
}

static int rovl_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct rovl *o = dev->priv;
	u8 *out = buf;

	while (len) {
		u64 blk = off & ~(ROVL_BLK - 1), in = off - blk;
		size_t n = ROVL_BLK - in < len ? ROVL_BLK - in : len;
		bool found;
		u32 i = find(o, blk, &found);
		int ret;

		if (found) {
			memcpy(out, o->b[i].data + in, n);
		} else {
			/* one read for the run of blocks the overlay lacks */
			u64 stop = i < o->n ? o->b[i].off : U64_MAX;

			if (stop - off < len)
				n = stop - off;
			else
				n = len;
			ret = refs_dev_read(o->base, off, out, n);
			if (ret)
				return ret;
		}
		out += n;
		off += n;
		len -= n;
	}
	return 0;
}

static int grow(struct rovl *o)
{
	u32 cap = o->cap ? 2 * o->cap : 64;
	struct rovl_blk *nb;

	if (o->cap > U32_MAX / 2)
		return -EFBIG;
	nb = refs_alloc((size_t)cap * sizeof(*nb));
	if (!nb)
		return -ENOMEM;
	if (o->n)
		memcpy(nb, o->b, o->n * sizeof(*nb));
	refs_free(o->b);
	o->b = nb;
	o->cap = cap;
	return 0;
}

/* the block at @blk, added (filled from the base) when it is not there */
static int get_blk(struct rovl *o, u64 blk, u8 **data)
{
	bool found;
	u32 i = find(o, blk, &found);
	u8 *d;
	int ret;

	if (found) {
		*data = o->b[i].data;
		return 0;
	}
	if ((u64)(o->n + 1) * ROVL_BLK > o->limit)
		return -EFBIG;
	if (o->n == o->cap) {
		ret = grow(o);
		if (ret)
			return ret;
	}
	d = refs_alloc(ROVL_BLK);
	if (!d)
		return -ENOMEM;
	ret = refs_dev_read(o->base, blk, d, ROVL_BLK);
	if (ret) {
		refs_free(d);
		return ret;
	}
	memmove(&o->b[i + 1], &o->b[i], (o->n - i) * sizeof(*o->b));
	o->b[i].off = blk;
	o->b[i].data = d;
	o->n++;
	*data = d;
	return 0;
}

static int rovl_write(struct refs_dev *dev, u64 off, const void *buf,
		      size_t len)
{
	struct rovl *o = dev->priv;
	const u8 *in = buf;
	u64 first = off & ~(ROVL_BLK - 1), need = 0, b;
	int ret;

	/* the bound first: a refused write changes nothing */
	for (b = first; b < off + len; b += ROVL_BLK) {
		bool found;

		find(o, b, &found);
		if (!found)
			need++;
	}
	if ((o->n + need) * ROVL_BLK > o->limit)
		return -EFBIG;
	while (len) {
		u64 blk = off & ~(ROVL_BLK - 1), at = off - blk;
		size_t n = ROVL_BLK - at < len ? ROVL_BLK - at : len;
		u8 *d;

		ret = get_blk(o, blk, &d);
		if (ret)
			return ret;
		memcpy(d + at, in, n);
		in += n;
		off += n;
		len -= n;
	}
	return 0;
}

/* the overlay is memory: a flush only counts (the tests check the order) */
static int rovl_flush(struct refs_dev *dev)
{
	struct rovl *o = dev->priv;

	o->flushes++;
	return 0;
}

static void rovl_release(struct refs_dev *dev)
{
	struct rovl *o = dev->priv;
	u32 i;

	for (i = 0; i < o->n; i++)
		refs_free(o->b[i].data);
	refs_free(o->b);
	if (o->own_base)
		refs_dev_put(o->base);
	refs_free(o);
	refs_free(dev);
}

static const struct refs_dev_ops rovl_ops = {
	.read = rovl_read,
	.write = rovl_write,
	.flush = rovl_flush,
	.release = rovl_release,
};

/**
 * refs_rovl_create() - an overlay over a device (FR-030)
 * @base: the volume's device; read only through the overlay, never written
 * @own_base: the overlay releases @base with itself
 * @limit: the most bytes it may hold (FR-022), a multiple of 4096
 * @out: the overlay, writable; release with refs_dev_put()
 *
 * Return: 0, -EINVAL, or -ENOMEM.
 */
int refs_rovl_create(struct refs_dev *base, bool own_base, u64 limit,
		     struct refs_dev **out)
{
	struct refs_dev *dev;
	struct rovl *o;

	if (!base || !out || !limit || base->size < ROVL_BLK)
		return -EINVAL;
	dev = refs_zalloc(sizeof(*dev));
	o = refs_zalloc(sizeof(*o));
	if (!dev || !o) {
		refs_free(dev);
		refs_free(o);
		return -ENOMEM;
	}
	o->base = base;
	o->own_base = own_base;
	o->limit = limit;
	dev->ops = &rovl_ops;
	dev->priv = o;
	/* whole blocks only: a block past the end would read past the base */
	dev->size = base->size & ~(ROVL_BLK - 1);
	dev->writable = true;
	*out = dev;
	return 0;
}

static struct rovl *priv(const struct refs_dev *dev)
{
	return dev && dev->ops == &rovl_ops ? dev->priv : NULL;
}

/**
 * refs_rovl_bytes() - the bytes an overlay holds
 * @dev: the overlay
 *
 * Return: the count, 0 for a device that is not an overlay.
 */
u64 refs_rovl_bytes(const struct refs_dev *dev)
{
	const struct rovl *o = priv(dev);

	return o ? (u64)o->n * ROVL_BLK : 0;
}

/**
 * refs_rovl_flushes() - flushes an overlay was asked for (tests)
 * @dev: the overlay
 *
 * Return: the count.
 */
u32 refs_rovl_flushes(const struct refs_dev *dev)
{
	const struct rovl *o = priv(dev);

	return o ? o->flushes : 0;
}

/**
 * refs_rovl_freeze() - make an overlay read-only
 * @dev: the overlay
 *
 * After the replay's commit (R1): readers open the volume through it and
 * nothing may change it any more.
 */
void refs_rovl_freeze(struct refs_dev *dev)
{
	if (priv(dev))
		dev->writable = false;
}

/**
 * refs_rovl_own_base() - let an overlay release its base with itself
 * @dev: the overlay
 */
void refs_rovl_own_base(struct refs_dev *dev)
{
	struct rovl *o = priv(dev);

	if (o)
		o->own_base = true;
}

/**
 * refs_rovl_each() - every block an overlay holds, in offset order
 * @dev: the overlay
 * @fn: called with the block's byte offset and its 4096 bytes
 * @ctx: passed to @fn
 *
 * Return: 0, -EINVAL for a device that is not an overlay, or @fn's error.
 */
int refs_rovl_each(const struct refs_dev *dev,
		   int (*fn)(void *ctx, u64 off, const u8 *data), void *ctx)
{
	const struct rovl *o = priv(dev);
	u32 i;
	int ret;

	if (!o)
		return -EINVAL;
	for (i = 0; i < o->n; i++) {
		/* up to 16384 blocks (64 MiB), each written by @fn */
		refs_cond_resched();
		ret = fn(ctx, o->b[i].off, o->b[i].data);
		if (ret)
			return ret;
	}
	return 0;
}
