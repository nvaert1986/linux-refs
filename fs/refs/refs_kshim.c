// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_kshim.c - kernel back end of the shim: memory, logging, the
 * block-device reader (spec 008 T002) and writer (spec 038 T004) and the
 * decompressors (spec 013).
 */
#include <linux/blkdev.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/printk.h>
#include <linux/ratelimit.h>
#include <linux/sched.h>
#include <linux/slab.h>

#include <linux/crc32.h>
#if IS_ENABLED(CONFIG_CRC64)
#include <linux/crc64.h>
#endif
/* the kernel's own decompressors (spec 013 clarification 2) */
#if IS_ENABLED(CONFIG_LZ4_DECOMPRESS)
#include <linux/lz4.h>
#endif
#if IS_ENABLED(CONFIG_ZSTD_DECOMPRESS)
#include <linux/zstd.h>
#endif

#include "refs_kernel.h"
#include "refs_crc.h"

/**
 * refs_zalloc() - allocate zeroed memory
 * @size: number of bytes
 *
 * Context: may sleep.
 * Return: the memory, or NULL if it cannot be allocated.
 */
void *refs_zalloc(size_t size)
{
	return kvzalloc(size, GFP_KERNEL);
}

/**
 * refs_alloc() - allocate memory that is not zeroed
 * @size: number of bytes
 *
 * Only for buffers the caller fills completely before reading them (the
 * page data of refs_page_read(), spec 012 T008).
 *
 * Context: may sleep.
 * Return: the memory, or NULL if it cannot be allocated.
 */
void *refs_alloc(size_t size)
{
	return kvmalloc(size, GFP_KERNEL);
}

/**
 * refs_free() - free memory from refs_zalloc() or refs_alloc()
 * @ptr: the memory; NULL is allowed
 */
void refs_free(void *ptr)
{
	kvfree(ptr);
}

/**
 * refs_cond_resched() - let other tasks run in a long loop of the core
 *
 * Every core call runs in process context under the superblock's mutex
 * (struct refs_sb_info @lock) or in a KUnit thread, never under a spinlock:
 * the core allocates with GFP_KERNEL throughout.
 *
 * Context: may sleep.
 */
void refs_cond_resched(void)
{
	cond_resched();
}

/**
 * refs_crc32c_update() - CRC-32C register update from the kernel library
 * @crc: register value
 * @p: data
 * @len: length in bytes
 *
 * Return: the new register value (no inversion, like crc32c()).
 */
u32 refs_crc32c_update(u32 crc, const void *p, size_t len)
{
	return crc32c(crc, p, len);
}

/**
 * refs_crc64_update() - CRC-64/NVME register update
 * @crc: register value
 * @p: data
 * @len: length in bytes
 *
 * Uses crc64_nvme() when the kernel has CONFIG_CRC64 (it inverts on entry
 * and exit, so the register is inverted around the call), else the table
 * code of refs_crc.c.
 *
 * Return: the new register value.
 */
u64 refs_crc64_update(u64 crc, const void *p, size_t len)
{
#if IS_ENABLED(CONFIG_CRC64)
	return ~crc64_nvme(~crc, p, len);
#else
	return refs_crc64_generic(crc, p, len);
#endif
}

static void refs_vlog(enum refs_log_level level, const char *fmt,
		      va_list args)
{
	struct va_format vaf;
	va_list copy;

	/* a va_list parameter decays to a pointer; %pV needs a real va_list */
	va_copy(copy, args);
	vaf.fmt = fmt;
	vaf.va = &copy;
	switch (level) {
	case REFS_LOG_ERR:
		pr_err("refs: %pV\n", &vaf);
		break;
	case REFS_LOG_WARN:
		pr_warn("refs: %pV\n", &vaf);
		break;
	case REFS_LOG_INFO:
		pr_info("refs: %pV\n", &vaf);
		break;
	default:
		pr_debug("refs: %pV\n", &vaf);
		break;
	}
	va_end(copy);
}

/**
 * refs_log() - log a message to the kernel log
 * @level: severity
 * @fmt: printf-style format
 */
void refs_log(enum refs_log_level level, const char *fmt, ...)
{
	va_list args;

	va_start(args, fmt);
	refs_vlog(level, fmt, args);
	va_end(args);
}

static DEFINE_RATELIMIT_STATE(refs_log_rs, DEFAULT_RATELIMIT_INTERVAL,
			      DEFAULT_RATELIMIT_BURST);

/**
 * refs_log_ratelimited() - log with the kernel's default rate limit
 * @level: severity
 * @fmt: printf-style format
 */
void refs_log_ratelimited(enum refs_log_level level, const char *fmt, ...)
{
	va_list args;

	if (!__ratelimit(&refs_log_rs))
		return;
	va_start(args, fmt);
	refs_vlog(level, fmt, args);
	va_end(args);
}

/*
 * A folio of the block device, up to date. read_mapping_folio() waits for
 * the read killably: with a fatal signal pending it gives -EINTR, and a
 * commit that read the volume in the fsync(2) of a process being killed
 * (the device's page cache dropped, drop_caches) failed and stopped
 * writing for the whole mount. A volume read never fails for a signal:
 * the folio is then read again with an uninterruptible wait.
 */
static struct folio *refs_bdev_folio(struct address_space *mapping,
				     pgoff_t index)
{
	struct folio *folio;
	int err;

	folio = read_mapping_folio(mapping, index, NULL);
	if (!IS_ERR(folio) || PTR_ERR(folio) != -EINTR)
		return folio;
	folio = __filemap_get_folio(mapping, index, FGP_LOCK | FGP_CREAT,
				    mapping_gfp_mask(mapping));
	if (IS_ERR(folio))
		return folio;
	if (folio_test_uptodate(folio)) {
		folio_unlock(folio);
		return folio;
	}
	/* read_folio() unlocks the folio once the read ends */
	err = mapping->a_ops->read_folio(NULL, folio);
	if (!err) {
		folio_wait_locked(folio);
		if (!folio_test_uptodate(folio))
			err = -EIO;
	}
	if (err) {
		folio_put(folio);
		return ERR_PTR(err);
	}
	return folio;
}

/*
 * Reads through the block device's page cache, folio by folio, so that
 * 512- and 4096-byte logical sectors behave alike and repeated reads of
 * the same metadata come from memory. The range was checked against the
 * device size by refs_dev_read().
 */
static int refs_bdev_read(struct refs_dev *dev, u64 off, void *buf,
			  size_t len)
{
	struct block_device *bdev = dev->priv;
	struct address_space *mapping = bdev->bd_mapping;
	char *to = buf;

	while (len) {
		struct folio *folio;
		size_t in, n;

		folio = refs_bdev_folio(mapping, off >> PAGE_SHIFT);
		if (IS_ERR(folio))
			return -EIO;
		in = offset_in_folio(folio, off);
		n = min_t(size_t, len, folio_size(folio) - in);
		memcpy_from_folio(to, folio, in, n);
		folio_put(folio);
		to += n;
		off += n;
		len -= n;
	}
	return 0;
}

#ifdef REFS_FS_WRITE
/*
 * Writes go through the same page cache of the block device as the reads
 * (spec 038 T004), so a read after a write sees it: each folio is read
 * (when not up to date), changed, marked dirty. Nothing is durable before
 * refs_bdev_flush(), which 030 calls between the pages and the
 * checkpoint and after the checkpoint (F-WR-040): it writes back every
 * dirty folio of the device, waits for them, then flushes the device's
 * cache. Dirty folios may reach the device earlier (writeback); the core
 * never relies on a write not being durable.
 */
static int refs_bdev_write(struct refs_dev *dev, u64 off, const void *buf,
			   size_t len)
{
	struct block_device *bdev = dev->priv;
	struct address_space *mapping = bdev->bd_mapping;
	const char *from = buf;

	while (len) {
		struct folio *folio;
		size_t in, n;

		folio = refs_bdev_folio(mapping, off >> PAGE_SHIFT);
		if (IS_ERR(folio))
			return -EIO;
		in = offset_in_folio(folio, off);
		n = min_t(size_t, len, folio_size(folio) - in);
		folio_lock(folio);
		if (folio->mapping != mapping) {	/* not for a block device */
			folio_unlock(folio);
			folio_put(folio);
			return -EIO;
		}
		memcpy_to_folio(folio, in, from, n);
		folio_mark_dirty(folio);
		folio_unlock(folio);
		folio_put(folio);
		from += n;
		off += n;
		len -= n;
	}
	return 0;
}

static int refs_bdev_flush(struct refs_dev *dev)
{
	struct block_device *bdev = dev->priv;
	int ret;

	ret = sync_blockdev(bdev);
	if (!ret)
		ret = blkdev_issue_flush(bdev);
	return ret ? -EIO : 0;
}
#endif

static void refs_bdev_release(struct refs_dev *dev)
{
	kfree(dev);		/* the block device belongs to the superblock */
}

static const struct refs_dev_ops refs_bdev_ops = {
	.read = refs_bdev_read,
#ifdef REFS_FS_WRITE
	.write = refs_bdev_write,
	.flush = refs_bdev_flush,
#endif
	.release = refs_bdev_release,
};

/**
 * refs_bdev_create() - create a device that reads from a block device
 * @bdev: the block device (not owned; it must outlive the device)
 * @out: receives the device; release it with refs_dev_put()
 *
 * The device is not writable; the writer (spec 038) sets
 * &refs_dev.writable once the mount gates passed on a read-write mount.
 *
 * Context: may sleep.
 * Return: 0, or -ENOMEM.
 */
int refs_bdev_create(struct block_device *bdev, struct refs_dev **out)
{
	struct refs_dev *dev = kzalloc(sizeof(*dev), GFP_KERNEL);

	if (!dev)
		return -ENOMEM;
	dev->ops = &refs_bdev_ops;
	dev->priv = bdev;
	dev->size = bdev_nr_bytes(bdev);
	*out = dev;
	return 0;
}

#if !IS_ENABLED(CONFIG_LZ4_DECOMPRESS) || !IS_ENABLED(CONFIG_ZSTD_DECOMPRESS)
/* A codec this kernel lacks: the per-file refusal names the option */
static int refs_no_codec(const char *name, const char *option)
{
	pr_warn_ratelimited("refs: compressed data in %s format: this kernel has no %s decompressor (%s); file refused\n",
			    name, name, option);
	return -EOPNOTSUPP;
}
#endif

#if IS_ENABLED(CONFIG_ZSTD_DECOMPRESS)
struct refs_zstd {
	zstd_dctx *dctx;
	size_t size;
	u8 ws[];
};

static int refs_zstd_decode(void **ctx, const void *src, u32 slen, void *dst,
			    u32 dlen)
{
	struct refs_zstd *z = *ctx;
	size_t got;

	if (!z) {
		size_t size = zstd_dctx_workspace_bound();

		z = kvmalloc(sizeof(*z) + size, GFP_KERNEL);
		if (!z)
			return -ENOMEM;
		z->size = size;
		z->dctx = zstd_init_dctx(z->ws, size);
		if (!z->dctx) {
			kvfree(z);
			return -ENOMEM;
		}
		*ctx = z;
	}
	/* exactly one frame (F-FEAT-048), all of @src */
	got = zstd_find_frame_compressed_size(src, slen);
	if (zstd_is_error(got) || got != slen)
		return -EINVAL;
	got = zstd_decompress_dctx(z->dctx, dst, dlen, src, slen);
	return !zstd_is_error(got) && got == dlen ? 0 : -EINVAL;
}
#endif

/**
 * refs_pcache_default() - the kernel's verified-page cache (spec 012)
 * @bytes: set to 0
 *
 * The kernel driver passes its own cache (refs_kpcache_ops, spec 012
 * T007) in refs_open_opts; there is no environment default.
 *
 * Return: NULL.
 */
const struct refs_pcache_ops *refs_pcache_default(u64 *bytes)
{
	*bytes = 0;
	return NULL;
}

/**
 * refs_decompress() - decode one compression unit (see refs_shim.h)
 * @ctx: codec context
 * @format: 1 LZ4 block, 2 ZSTD frame
 * @src: stored bytes
 * @slen: their length
 * @dst: destination
 * @dlen: exact uncompressed length
 *
 * Context: may sleep (the first ZSTD unit allocates the context).
 * Return: 0, -EOPNOTSUPP, -ENOMEM or -EINVAL.
 */
int refs_decompress(void **ctx, u16 format, const void *src, u32 slen,
		    void *dst, u32 dlen)
{
	if (slen > INT_MAX || dlen > INT_MAX)
		return -EINVAL;
	switch (format) {
	case 1:
#if IS_ENABLED(CONFIG_LZ4_DECOMPRESS)
		return LZ4_decompress_safe(src, dst, slen, dlen) == (int)dlen ?
		       0 : -EINVAL;
#else
		return refs_no_codec("LZ4", "CONFIG_LZ4_DECOMPRESS");
#endif
	case 2:
#if IS_ENABLED(CONFIG_ZSTD_DECOMPRESS)
		return refs_zstd_decode(ctx, src, slen, dst, dlen);
#else
		return refs_no_codec("ZSTD", "CONFIG_ZSTD_DECOMPRESS");
#endif
	default:
		return -EINVAL;
	}
}

/**
 * refs_decompress_free() - free a codec context
 * @ctx: the context, or NULL
 */
void refs_decompress_free(void *ctx)
{
	kvfree(ctx);
}
