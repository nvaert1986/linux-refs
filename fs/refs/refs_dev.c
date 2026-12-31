// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_dev.c - bounds-checked device reads and writes and the memory-backed
 * device.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. Uses only refs_env.h and refs_shim.h.
 */
#include "refs_format.h"
#include "refs_shim.h"
#include "refs_vbr.h"

/**
 * refs_dev_read() - read a byte range from a device
 * @dev: the device
 * @off: byte offset of the first byte
 * @buf: destination, at least @len bytes
 * @len: number of bytes, must be greater than zero
 *
 * The whole range must lie inside the device; a request that is partly
 * outside is refused rather than shortened, so a caller never gets fewer
 * bytes than it asked for.
 *
 * Return: 0 on success, -EINVAL for a missing device or buffer or a zero
 * length, -ERANGE for a range outside the device (including offset
 * overflow), or the error of the back end.
 */
int refs_dev_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	u64 end;

	if (unlikely(!dev || !dev->ops || !dev->ops->read || !buf || !len))
		return -EINVAL;
	if (unlikely(check_add_overflow(off, (u64)len, &end)))
		return -ERANGE;
	if (unlikely(end > dev->size))
		return -ERANGE;
	return dev->ops->read(dev, off, buf, len);
}

/**
 * refs_dev_write() - write a byte range to a device
 * @dev: the device
 * @off: byte offset of the first byte
 * @buf: source, at least @len bytes
 * @len: number of bytes, must be greater than zero
 *
 * Checked like refs_dev_read(); a device that was not opened for writing is
 * refused first, so a read-only device handed to a caller that only reads
 * can never be written by a bug. The range is written whole or not at all
 * as far as the back end can tell: a failure leaves the content of the
 * range undefined, and the caller treats the write as lost.
 *
 * Return: 0 on success, -EINVAL for a missing device, buffer or back end
 * or a zero length, -EROFS when the device is not writable, -EOPNOTSUPP
 * for a writable device without a write operation, -ERANGE for a range
 * outside the device (including offset overflow), or the error of the back
 * end.
 */
int refs_dev_write(struct refs_dev *dev, u64 off, const void *buf, size_t len)
{
	u64 end;

	if (unlikely(!dev || !dev->ops || !buf || !len))
		return -EINVAL;
	if (unlikely(!dev->writable))
		return -EROFS;
	if (unlikely(!dev->ops->write))
		return -EOPNOTSUPP;
	if (unlikely(check_add_overflow(off, (u64)len, &end)))
		return -ERANGE;
	if (unlikely(end > dev->size))
		return -ERANGE;
	return dev->ops->write(dev, off, buf, len);
}

/**
 * refs_dev_flush() - make all earlier writes durable
 * @dev: the device
 *
 * A full cache flush, as Windows uses (F-WR-040). A missing flush is an
 * error and never success: the commit order of F-WR-040 depends on it.
 *
 * Return: 0 on success, -EINVAL for a missing device, -EOPNOTSUPP when the
 * back end has no flush, or the error of the back end.
 */
int refs_dev_flush(struct refs_dev *dev)
{
	if (unlikely(!dev || !dev->ops))
		return -EINVAL;
	if (unlikely(!dev->ops->flush))
		return -EOPNOTSUPP;
	return dev->ops->flush(dev);
}

/**
 * refs_dev_write_clusters() - write whole clusters at a real LCN
 * @dev: the device
 * @v: geometry of the volume
 * @lcn: real cluster number of the first cluster
 * @buf: source, @n clusters of v->cluster_size bytes
 * @n: number of clusters, must be greater than zero
 *
 * The clusters must lie inside the volume. No function of the core writes a
 * range that is not cluster aligned.
 *
 * Return: 0 on success, -EINVAL for a zero count or a geometry without
 * clusters, -ERANGE when the clusters are not all inside the volume, or
 * the error of refs_dev_write().
 */
int refs_dev_write_clusters(struct refs_dev *dev, const struct refs_vbr *v,
			    u64 lcn, const void *buf, u32 n)
{
	u64 end, bytes, off;

	if (unlikely(!v || !n || !v->cluster_size))
		return -EINVAL;
	if (unlikely(check_add_overflow(lcn, (u64)n, &end) ||
		     end > v->clusters))
		return -ERANGE;
	if (unlikely(check_mul_overflow(lcn, (u64)v->cluster_size, &off)))
		return -ERANGE;
	bytes = (u64)n * v->cluster_size;
	if (unlikely(bytes > SIZE_MAX))
		return -ERANGE;
	return refs_dev_write(dev, off, buf, (size_t)bytes);
}

/**
 * refs_dev_write_block() - write one 16 KiB metadata block of a 1.x volume
 * @dev: the device
 * @v: geometry of a ReFS 1.1 or 1.2 volume
 * @block: block number (byte offset = block x 16 KiB, F-V1X-004)
 * @buf: source, REFS_V1X_BLOCK_SIZE bytes
 *
 * On ReFS 1.x a page is a quarter of a cluster, so its write is not cluster
 * aligned: the other three blocks may hold live pages and are not touched.
 * The counterpart of refs_read_v1x_block(), but bounded by the rounded block
 * count, which the allocators cover.
 *
 * Return: 0 on success, -EINVAL for a missing buffer or a volume that is not
 * 1.x, -ERANGE for a block outside the volume, or the error of
 * refs_dev_write().
 */
int refs_dev_write_block(struct refs_dev *dev, const struct refs_vbr *v,
			 u64 block, const void *buf)
{
	if (unlikely(!v || !v->v1x || !buf))
		return -EINVAL;
	if (unlikely(block >= v->v1x_blocks ||
		     block > U64_MAX / REFS_V1X_BLOCK_SIZE))
		return -ERANGE;
	return refs_dev_write(dev, block * REFS_V1X_BLOCK_SIZE, buf,
			      REFS_V1X_BLOCK_SIZE);
}

/**
 * refs_dev_put() - release a device
 * @dev: the device; NULL is allowed
 */
void refs_dev_put(struct refs_dev *dev)
{
	if (dev && dev->ops && dev->ops->release)
		dev->ops->release(dev);
}

/*
 * A memory device: the dev is the first member so that the release hook can
 * free the whole object; priv points to the copy of the volume.
 */
struct refs_memdev {
	struct refs_dev dev;
	u32 flushes;
};

static int refs_memdev_read(struct refs_dev *dev, u64 off, void *buf,
			    size_t len)
{
	memcpy(buf, (const u8 *)dev->priv + off, len);
	return 0;
}

static int refs_memdev_write(struct refs_dev *dev, u64 off, const void *buf,
			     size_t len)
{
	memcpy((u8 *)dev->priv + off, buf, len);
	return 0;
}

static int refs_memdev_flush(struct refs_dev *dev)
{
	struct refs_memdev *m = (struct refs_memdev *)dev;

	m->flushes++;
	return 0;
}

static void refs_memdev_release(struct refs_dev *dev)
{
	refs_free(dev->priv);
	refs_free((struct refs_memdev *)dev);
}

static const struct refs_dev_ops refs_memdev_ops = {
	.read = refs_memdev_read,
	.release = refs_memdev_release,
};

static const struct refs_dev_ops refs_memdev_rw_ops = {
	.read = refs_memdev_read,
	.write = refs_memdev_write,
	.flush = refs_memdev_flush,
	.release = refs_memdev_release,
};

static int refs_memdev_make(const void *data, size_t len, bool rw,
			    struct refs_dev **out)
{
	struct refs_memdev *m;
	void *copy;

	if (!data || !len || !out)
		return -EINVAL;
	m = refs_zalloc(sizeof(*m));
	if (!m)
		return -ENOMEM;
	copy = refs_zalloc(len);
	if (!copy) {
		refs_free(m);
		return -ENOMEM;
	}
	memcpy(copy, data, len);
	m->dev.ops = rw ? &refs_memdev_rw_ops : &refs_memdev_ops;
	m->dev.priv = copy;
	m->dev.size = len;
	m->dev.writable = rw;
	*out = &m->dev;
	return 0;
}

/**
 * refs_memdev_create() - create a device backed by a copy of a buffer
 * @data: the bytes of the volume
 * @len: number of bytes, must be greater than zero
 * @out: receives the new device; release it with refs_dev_put()
 *
 * Used by unit tests and fuzz harnesses. The device is read-only.
 *
 * Return: 0 on success, -EINVAL for missing arguments or a zero length,
 * -ENOMEM if memory is short.
 */
int refs_memdev_create(const void *data, size_t len, struct refs_dev **out)
{
	return refs_memdev_make(data, len, false, out);
}

/**
 * refs_memdev_create_rw() - create a writable device backed by a copy
 * @data: the bytes of the volume
 * @len: number of bytes, must be greater than zero
 * @out: receives the new device; release it with refs_dev_put()
 *
 * Like refs_memdev_create(), but the device accepts refs_dev_write() and
 * refs_dev_flush(); a flush only counts (see refs_memdev_flushes()), as
 * the memory is as durable as it gets. Used by unit tests.
 *
 * Return: 0 on success, -EINVAL for missing arguments or a zero length,
 * -ENOMEM if memory is short.
 */
int refs_memdev_create_rw(const void *data, size_t len, struct refs_dev **out)
{
	return refs_memdev_make(data, len, true, out);
}

/**
 * refs_memdev_flushes() - number of flushes a writable memory device got
 * @dev: a device made by refs_memdev_create_rw()
 *
 * Return: the count, or 0 for any other device.
 */
u32 refs_memdev_flushes(const struct refs_dev *dev)
{
	if (!dev || dev->ops != &refs_memdev_rw_ops)
		return 0;
	return ((const struct refs_memdev *)dev)->flushes;
}
