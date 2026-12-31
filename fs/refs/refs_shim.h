/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_shim.h - the interface between the shared core and its environment.
 *
 * The core reads volumes, allocates memory and logs only through this
 * interface. The memory-backed device is part of the core; every other
 * function is implemented once per environment: refs_kshim.c in the kernel,
 * userspace/refs_user.c in userspace. Errors are negative errno values in
 * both environments. Writing is optional: a device can be written only
 * when its back end has a write operation and it was opened for writing
 * (spec 030); every device that existing callers open stays read-only.
 */
#ifndef REFS_SHIM_H
#define REFS_SHIM_H

#include "refs_env.h"

struct refs_dev;
struct refs_vbr;

/**
 * struct refs_dev_ops - operations of a volume device
 * @read: read exactly @len bytes at byte offset @off into @buf. The range
 *	has already been checked by refs_dev_read(). Returns 0 or a negative
 *	errno; a back end that gets fewer bytes than requested returns -EIO.
 * @write: write exactly @len bytes from @buf at byte offset @off; optional.
 *	The range has already been checked by refs_dev_write() and the device
 *	is writable. Returns 0 or a negative errno; a back end that writes
 *	fewer bytes than requested returns -EIO.
 * @flush: make every write so far durable (a full cache flush, F-WR-040);
 *	optional. Returns 0 or a negative errno.
 * @release: free the device and everything it owns; may be NULL.
 */
struct refs_dev_ops {
	int (*read)(struct refs_dev *dev, u64 off, void *buf, size_t len);
	int (*write)(struct refs_dev *dev, u64 off, const void *buf,
		     size_t len);
	int (*flush)(struct refs_dev *dev);
	void (*release)(struct refs_dev *dev);
};

/**
 * struct refs_dev - a volume device
 * @ops: device operations
 * @priv: back-end private data
 * @size: size of the volume in bytes
 * @writable: the device was opened for writing; refs_dev_write() refuses
 *	with -EROFS while this is false, whatever the back end can do
 */
struct refs_dev {
	const struct refs_dev_ops *ops;
	void *priv;
	u64 size;
	bool writable;
};

int refs_dev_read(struct refs_dev *dev, u64 off, void *buf, size_t len);
int refs_dev_write(struct refs_dev *dev, u64 off, const void *buf, size_t len);
int refs_dev_flush(struct refs_dev *dev);
int refs_dev_write_clusters(struct refs_dev *dev, const struct refs_vbr *v,
			    u64 lcn, const void *buf, u32 n);
int refs_dev_write_block(struct refs_dev *dev, const struct refs_vbr *v,
			 u64 block, const void *buf);
void refs_dev_put(struct refs_dev *dev);
int refs_memdev_create(const void *data, size_t len, struct refs_dev **out);
int refs_memdev_create_rw(const void *data, size_t len, struct refs_dev **out);
u32 refs_memdev_flushes(const struct refs_dev *dev);

void *refs_zalloc(size_t size);
/* not zeroed: only for buffers the caller fills completely before use */
void *refs_alloc(size_t size);
void refs_free(void *ptr);

/*
 * A point where a long loop of the core lets other tasks run: the kernel's
 * cond_resched(), nothing in userspace. Only where the core may sleep
 * anyway: on a path that allocates with refs_zalloc() (GFP_KERNEL), never
 * under a spinlock or in an RCU walk.
 */
void refs_cond_resched(void);

struct refs_pcache_ops;
/*
 * The environment's verified-page cache for refs_volume_open() (spec 012):
 * its operations and size per volume, or NULL for none
 */
const struct refs_pcache_ops *refs_pcache_default(u64 *bytes);

/*
 * Raw CRC registers (no inversion), see refs_crc.h: CRC-32C (F-CSUM-009)
 * and CRC-64/NVME (F-CSUM-010).
 */
u32 refs_crc32c_update(u32 crc, const void *p, size_t len);
u64 refs_crc64_update(u64 crc, const void *p, size_t len);

/**
 * refs_decompress() - decode one compression unit (spec 013, F-FEAT-048)
 * @ctx: the caller's codec context: NULL at first, kept by the caller and
 *	freed with refs_decompress_free()
 * @format: 1: a raw LZ4 block; 2: one ZSTD frame
 * @src: the stored bytes
 * @slen: their length
 * @dst: destination
 * @dlen: the exact uncompressed length
 *
 * No codec of the driver's own: the kernel's LZ4 and ZSTD decompressors,
 * or liblz4 and libzstd in userspace, each optional.
 *
 * Return: 0 when all of @src decodes to exactly @dlen bytes; -EOPNOTSUPP
 * when the codec is not available (logged, naming the kernel option or
 * the package); -ENOMEM; -EINVAL for anything else.
 */
int refs_decompress(void **ctx, u16 format, const void *src, u32 slen,
		    void *dst, u32 dlen);
void refs_decompress_free(void *ctx);

/**
 * enum refs_log_level - log levels of refs_log()
 * @REFS_LOG_ERR: an error the caller reports
 * @REFS_LOG_WARN: something unexpected that does not stop the operation
 * @REFS_LOG_INFO: normal but noteworthy events
 * @REFS_LOG_DBG: debugging detail
 */
enum refs_log_level {
	REFS_LOG_ERR,
	REFS_LOG_WARN,
	REFS_LOG_INFO,
	REFS_LOG_DBG,
};

__printf(2, 3) void refs_log(enum refs_log_level level, const char *fmt, ...);
/* true when the line was logged, false when the rate limit dropped it */
__printf(2, 3) bool refs_log_ratelimited(enum refs_log_level level,
					 const char *fmt, ...);

#define refs_err(fmt, ...) refs_log(REFS_LOG_ERR, fmt, ##__VA_ARGS__)
#define refs_warn(fmt, ...) refs_log(REFS_LOG_WARN, fmt, ##__VA_ARGS__)
#define refs_info(fmt, ...) refs_log(REFS_LOG_INFO, fmt, ##__VA_ARGS__)
#define refs_dbg(fmt, ...) refs_log(REFS_LOG_DBG, fmt, ##__VA_ARGS__)
#define refs_err_ratelimited(fmt, ...) \
	refs_log_ratelimited(REFS_LOG_ERR, fmt, ##__VA_ARGS__)

#endif /* REFS_SHIM_H */
