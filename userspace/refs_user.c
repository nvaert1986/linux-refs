// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_user.c - userspace back end of the shim: memory, logging and file
 * devices (image files, partition views or block devices), read-only or,
 * for refs_filedev_open_rw(), writable.
 */
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <linux/fs.h>

#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_user.h"
#include "refs_crc.h"
#include "refs_vbr.h"
#include "refs_wea.h"
#include "refs_wver.h"
#ifdef REFS_TEST_WRITE_LOG
#include <pthread.h>
#include "refs_wlog.h"
#endif

static int fail_alloc_after = -1;
static bool log_quiet;
static refs_user_log_fn log_fn;

void refs_user_fail_alloc_after(int n)
{
	fail_alloc_after = n;
}

#ifdef REFS_TEST_HOOKS
/*
 * The tool tests read synthetic volumes with small containers
 * (refs_vbr_any_container_size, refs_vbr.c) and may write EA lists
 * unpadded (refs_wea_pad, F-FEAT-054): only in the test build of
 * the tools (make test: userspace/build/test, -DREFS_TEST_HOOKS), never in
 * the tools that are installed or packaged (review N5)
 */
__attribute__((constructor)) static void refs_user_test_env(void)
{
	const char *pad = getenv("REFS_TEST_EA_PAD");

	if (getenv("REFS_TEST_ANY_CONTAINER_SIZE"))
		refs_vbr_any_container_size = true;
	/* the padding of EA lists: 8 (Windows' form) unless 1 is asked */
	if (pad && (!strcmp(pad, "1") || !strcmp(pad, "8")))
		refs_wea_pad = atoi(pad);
	/* spec 046 FR-042: write the versions whose switch is off (3.3) */
	if (getenv("REFS_TEST_WRITE_OLD"))
		refs_wver_test_old = true;
	/* spec 056 FR-012: the per-operation refusals (refs_alloc_load.h) */
	if (getenv("REFS_TEST_NO_OLDER_HOLD"))
		refs_alloc_test_no_hold = true;
}
#endif

void refs_user_set_log_quiet(bool quiet)
{
	log_quiet = quiet;
}

/**
 * refs_user_set_log_fn() - send the core's log lines elsewhere
 * @fn: called with the level and the formatted line (no prefix, no
 *	newline); NULL restores standard error
 *
 * The FUSE driver sends them to syslog once it runs in the background
 * (spec 007 T004). Called with the daemon's core lock held.
 */
void refs_user_set_log_fn(refs_user_log_fn fn)
{
	log_fn = fn;
}

/**
 * refs_zalloc() - allocate zeroed memory
 * @size: number of bytes
 *
 * Return: the memory, or NULL if it cannot be allocated.
 */
void *refs_zalloc(size_t size)
{
	if (fail_alloc_after == 0)
		return NULL;
	if (fail_alloc_after > 0)
		fail_alloc_after--;
	return calloc(1, size ? size : 1);
}

/**
 * refs_alloc() - allocate memory that is not zeroed
 * @size: number of bytes
 *
 * Only for buffers the caller fills completely before reading them (the
 * page data of refs_page_read(), spec 012 T008); counts for
 * refs_user_fail_alloc_after() as refs_zalloc() does.
 *
 * Return: the memory, or NULL if it cannot be allocated.
 */
void *refs_alloc(size_t size)
{
	if (fail_alloc_after == 0)
		return NULL;
	if (fail_alloc_after > 0)
		fail_alloc_after--;
	return malloc(size ? size : 1);
}

/**
 * refs_free() - free memory from refs_zalloc() or refs_alloc()
 * @ptr: the memory; NULL is allowed
 */
void refs_free(void *ptr)
{
	free(ptr);
}

/**
 * refs_cond_resched() - nothing to do: the system schedules a process
 */
void refs_cond_resched(void)
{
}

/**
 * refs_crc32c_update() - CRC-32C register update (table code)
 * @crc: register value
 * @p: data
 * @len: length in bytes
 *
 * Return: the new register value.
 */
u32 refs_crc32c_update(u32 crc, const void *p, size_t len)
{
	return refs_crc32c_generic(crc, p, len);
}

/*
 * CRC-64/NVME eight bytes at a time ("slicing by 8"): crc64_slice[0] is
 * the generic byte table, crc64_slice[k] advances a byte by k more bytes
 * of zeros. Built once from refs_crc64_generic() before main(); the kernel
 * uses its own crc64_nvme() instead (refs_kshim.c).
 */
static u64 crc64_slice[8][256];

__attribute__((constructor)) static void crc64_slice_init(void)
{
	unsigned int i, k;

	for (i = 0; i < 256; i++) {
		u8 b = i;

		crc64_slice[0][i] = refs_crc64_generic(0, &b, 1);
	}
	for (k = 1; k < 8; k++)
		for (i = 0; i < 256; i++) {
			u64 c = crc64_slice[k - 1][i];

			crc64_slice[k][i] = (c >> 8) ^ crc64_slice[0][c & 0xff];
		}
}

/**
 * refs_crc64_update() - CRC-64/NVME register update (slicing by 8)
 * @crc: register value
 * @p: data
 * @len: length in bytes
 *
 * Return: the new register value, the same as refs_crc64_generic().
 */
u64 refs_crc64_update(u64 crc, const void *p, size_t len)
{
	const u8 *b = p;

	while (len >= 8) {
		crc ^= refs_le64(b);
		crc = crc64_slice[7][crc & 0xff] ^
		      crc64_slice[6][(crc >> 8) & 0xff] ^
		      crc64_slice[5][(crc >> 16) & 0xff] ^
		      crc64_slice[4][(crc >> 24) & 0xff] ^
		      crc64_slice[3][(crc >> 32) & 0xff] ^
		      crc64_slice[2][(crc >> 40) & 0xff] ^
		      crc64_slice[1][(crc >> 48) & 0xff] ^
		      crc64_slice[0][crc >> 56];
		b += 8;
		len -= 8;
	}
	return refs_crc64_generic(crc, b, len);
}

static const char *const level_names[] = {
	[REFS_LOG_ERR] = "error",
	[REFS_LOG_WARN] = "warning",
	[REFS_LOG_INFO] = "info",
	[REFS_LOG_DBG] = "debug",
};

static void vlog(enum refs_log_level level, const char *fmt, va_list ap)
{
	if (log_quiet || (level == REFS_LOG_DBG && !getenv("REFS_DEBUG")))
		return;
	if (log_fn) {
		char line[512];

		vsnprintf(line, sizeof(line), fmt, ap);
		log_fn(level, line);
		return;
	}
	fprintf(stderr, "refs: %s: ", level_names[level]);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
}

/**
 * refs_log() - log a message to standard error
 * @level: severity; debug messages only appear with REFS_DEBUG set
 * @fmt: printf-style format
 */
void refs_log(enum refs_log_level level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog(level, fmt, ap);
	va_end(ap);
}

/**
 * refs_log_ratelimited() - log at most 10 messages per 5 seconds
 * @level: severity
 * @fmt: printf-style format
 *
 * Same limits as the kernel's default ratelimit.
 *
 * Return: true when the message was logged, false when the limit dropped it.
 */
bool refs_log_ratelimited(enum refs_log_level level, const char *fmt, ...)
{
	static time_t window;
	static int count;
	time_t now = time(NULL);
	va_list ap;

	if (now - window >= 5) {
		window = now;
		count = 0;
	}
	if (++count > 10)
		return false;
	va_start(ap, fmt);
	vlog(level, fmt, ap);
	va_end(ap);
	return true;
}

struct filedev {
	struct refs_dev dev;
	int fd;
#ifdef REFS_TEST_WRITE_LOG
	struct refs_wlog *wlog;
	pthread_mutex_t wlock;
#endif
};

static refs_user_pwrite_fn pwrite_fn;

/**
 * refs_user_set_pwrite() - replace pwrite() in file device writes (tests only)
 * @fn: the replacement, or NULL for the real pwrite()
 *
 * Lets a test make writes short or failing without a special file.
 */
void refs_user_set_pwrite(refs_user_pwrite_fn fn)
{
	pwrite_fn = fn;
}

static int filedev_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct filedev *f = (struct filedev *)dev;
	u8 *p = buf;

	while (len) {
		ssize_t n = pread(f->fd, p, len, (off_t)off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;	/* short read: never return partial data */
		p += n;
		off += (u64)n;
		len -= (size_t)n;
	}
	return 0;
}

/* Write all @len bytes: a short write is continued, never reported as done */
static int filedev_pwrite_all(struct filedev *f, u64 off, const void *buf,
			      size_t len)
{
	const u8 *p = buf;

	while (len) {
		ssize_t n = pwrite_fn ? pwrite_fn(f->fd, p, len, (off_t)off) :
					pwrite(f->fd, p, len, (off_t)off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;	/* no progress: do not loop forever */
		p += n;
		off += (u64)n;
		len -= (size_t)n;
	}
	return 0;
}

/* A full cache flush of the data (F-WR-040): fdatasync, also on block devices */
static int filedev_fdatasync(struct filedev *f)
{
	while (fdatasync(f->fd) < 0) {
		if (errno != EINTR)
			return -errno;
	}
	return 0;
}

#ifdef REFS_TEST_WRITE_LOG
/*
 * The crashlog build (spec 029 T024): every write and flush of a writable
 * file device is also appended to the write log named by REFS_WRITE_LOG
 * (REFS_WRITE_LOG_SECTOR: its sector size, default 512). The log order is
 * the order the writes reached the file, so the two calls run under a lock.
 * A failing log write is a failing device write: a test run must never go
 * on with an incomplete log.
 */
static int filedev_write(struct refs_dev *dev, u64 off, const void *buf,
			 size_t len)
{
	struct filedev *f = (struct filedev *)dev;
	int ret;

	if (len > REFS_WLOG_MAX_DATA)
		return -EINVAL;
	pthread_mutex_lock(&f->wlock);
	ret = filedev_pwrite_all(f, off, buf, len);
	if (!ret)
		ret = refs_wlog_write(f->wlog, off, buf, (u32)len, 0);
	pthread_mutex_unlock(&f->wlock);
	return ret;
}

static int filedev_flush(struct refs_dev *dev)
{
	struct filedev *f = (struct filedev *)dev;
	int ret;

	pthread_mutex_lock(&f->wlock);
	ret = filedev_fdatasync(f);
	if (!ret)
		ret = refs_wlog_flush(f->wlog);
	pthread_mutex_unlock(&f->wlock);
	return ret;
}

static int filedev_log_open(struct filedev *f, u64 size)
{
	const char *path = getenv("REFS_WRITE_LOG");
	const char *sec = getenv("REFS_WRITE_LOG_SECTOR");
	long sector = sec ? strtol(sec, NULL, 10) : 512;
	int ret;

	if (!path || !*path) {
		fprintf(stderr,
			"crashlog build: REFS_WRITE_LOG must name the write log (a new file)\n");
		return -EINVAL;
	}
	if (sector != 512 && sector != 4096)
		return -EINVAL;
	ret = refs_wlog_open(path, size, (u32)sector, &f->wlog);
	if (ret)
		fprintf(stderr, "crashlog build: %s: %s\n", path, strerror(-ret));
	else
		pthread_mutex_init(&f->wlock, NULL);
	return ret;
}

static void filedev_log_close(struct filedev *f)
{
	if (f->wlog) {
		refs_wlog_close(f->wlog);
		pthread_mutex_destroy(&f->wlock);
	}
}
#else
static int filedev_write(struct refs_dev *dev, u64 off, const void *buf,
			 size_t len)
{
	return filedev_pwrite_all((struct filedev *)dev, off, buf, len);
}

static int filedev_flush(struct refs_dev *dev)
{
	return filedev_fdatasync((struct filedev *)dev);
}
#endif

static void filedev_release(struct refs_dev *dev)
{
	struct filedev *f = (struct filedev *)dev;

#ifdef REFS_TEST_WRITE_LOG
	filedev_log_close(f);
#endif
	close(f->fd);
	refs_free(f);
}

static const struct refs_dev_ops filedev_ops = {
	.read = filedev_read,
	.release = filedev_release,
};

static const struct refs_dev_ops filedev_rw_ops = {
	.read = filedev_read,
	.write = filedev_write,
	.flush = filedev_flush,
	.release = filedev_release,
};

/**
 * refs_filedev_open() - open a file or block device read-only as a device
 * @path: image file, partition view or block device
 * @out: receives the device; release it with refs_dev_put()
 *
 * Return: 0 on success or a negative errno.
 */
int refs_filedev_open(const char *path, struct refs_dev **out)
{
	int fd;

	if (!path || !out)
		return -EINVAL;
	*out = NULL;
	/* O_NONBLOCK: a FIFO given as the image must not block the open */
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0)
		return -errno;
	return refs_filedev_from_fd(fd, out);
}

static int filedev_from_fd(int fd, bool rw, struct refs_dev **out)
{
	struct filedev *f;
	struct stat st;
	u64 size;
	int err;

	*out = NULL;
	if (fstat(fd, &st) < 0)
		goto fail_errno;
	if ((S_ISREG(st.st_mode) || S_ISBLK(st.st_mode)) &&
	    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK) < 0)
		goto fail_errno;
	if (S_ISBLK(st.st_mode)) {
		if (ioctl(fd, BLKGETSIZE64, &size) < 0)
			goto fail_errno;
	} else if (S_ISREG(st.st_mode)) {
		size = (u64)st.st_size;
	} else {
		close(fd);
		return -EINVAL;
	}
	f = refs_zalloc(sizeof(*f));
	if (!f) {
		close(fd);
		return -ENOMEM;
	}
	f->dev.ops = rw ? &filedev_rw_ops : &filedev_ops;
	f->dev.priv = NULL;
	f->dev.size = size;
	f->dev.writable = rw;
	f->fd = fd;
#ifdef REFS_TEST_WRITE_LOG
	if (rw) {
		err = filedev_log_open(f, size);
		if (err) {
			close(fd);
			refs_free(f);
			return err;
		}
	}
#endif
	*out = &f->dev;
	return 0;

fail_errno:
	err = -errno;
	close(fd);
	return err;
}

/**
 * refs_filedev_from_fd() - a device over a file already open (the image
 *	layer opens a parent once and checks that file, review N10)
 * @fd: open for reading; owned from now on, also on failure
 * @out: the device
 *
 * Return: 0, -EINVAL for anything but a regular file or block device, or
 * a negative errno.
 */
int refs_filedev_from_fd(int fd, struct refs_dev **out)
{
	return filedev_from_fd(fd, false, out);
}

/**
 * refs_filedev_rw_from_fd() - a writable device over a file the caller
 *	opened, checked and locked itself (mkfs.refs)
 * @fd: open for reading and writing; owned from now on, also on failure
 * @out: the device
 *
 * Return: 0, -EINVAL for anything but a regular file or block device, or
 * a negative errno.
 */
int refs_filedev_rw_from_fd(int fd, struct refs_dev **out)
{
	return filedev_from_fd(fd, true, out);
}

/**
 * refs_filedev_open_rw() - open an image or block device for writing
 * @path: image file or block device
 * @out: receives the device; release it with refs_dev_put()
 *
 * The device must not be in use (FR-002 of spec 030). A block device is
 * opened with O_EXCL, which fails while it is mounted or held by another
 * exclusive opener. O_EXCL does nothing on a regular file, so an image file
 * is locked with flock(LOCK_EX | LOCK_NB) for as long as the device is open;
 * a second writable open of the same file is refused. Naming the file is
 * the caller's statement that it is not in use by anything else. Writes
 * use pwrite() until every byte is written; the flush is fdatasync().
 *
 * Return: 0, -EINVAL for a missing argument or anything but a regular file
 * or block device, -EBUSY when the device or the file is in use, or a
 * negative errno.
 */
int refs_filedev_open_rw(const char *path, struct refs_dev **out)
{
	int flags = O_RDWR | O_CLOEXEC | O_NONBLOCK;
	struct stat st;
	bool blk;
	int fd;

	if (!path || !out)
		return -EINVAL;
	*out = NULL;
	if (stat(path, &st) < 0)
		return -errno;
	blk = S_ISBLK(st.st_mode);
	if (!blk && !S_ISREG(st.st_mode))
		return -EINVAL;
	if (blk)
		flags |= O_EXCL;
	fd = open(path, flags);
	if (fd < 0)
		return -errno;
	/* the path may have been replaced between stat() and open() */
	if (fstat(fd, &st) < 0 || S_ISBLK(st.st_mode) != blk ||
	    (!blk && !S_ISREG(st.st_mode))) {
		close(fd);
		return -EINVAL;
	}
	if (!blk && flock(fd, LOCK_EX | LOCK_NB) < 0) {
		int err = errno == EWOULDBLOCK ? -EBUSY : -errno;

		close(fd);
		return err;
	}
	return filedev_from_fd(fd, true, out);
}

struct slice {
	struct refs_dev *base;
	u64 off;
};

static int slicedev_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct slice *sl = dev->priv;

	return refs_dev_read(sl->base, sl->off + off, buf, len);
}

static void slicedev_release(struct refs_dev *dev)
{
	struct slice *sl = dev->priv;

	refs_dev_put(sl->base);
	refs_free(sl);
	refs_free(dev);
}

/* A slice of a writable device writes through (refs-fuse rw, spec 037) */
static int slicedev_write(struct refs_dev *dev, u64 off, const void *buf,
			  size_t len)
{
	struct slice *sl = dev->priv;

	if (off > dev->size || len > dev->size - off)
		return -EINVAL;
	return sl->base->ops->write(sl->base, sl->off + off, buf, len);
}

static int slicedev_flush(struct refs_dev *dev)
{
	struct slice *sl = dev->priv;

	return sl->base->ops->flush(sl->base);
}

static const struct refs_dev_ops slicedev_ops = {
	.read = slicedev_read,
	.release = slicedev_release,
};

static const struct refs_dev_ops slicedev_rw_ops = {
	.read = slicedev_read,
	.write = slicedev_write,
	.flush = slicedev_flush,
	.release = slicedev_release,
};

/**
 * refs_slicedev_create() - a device for the bytes of @base from @off on,
 *	for example a partition inside a whole-disk image
 * @base: the device; owned by the slice from now on, also on failure
 * @off: byte offset of the slice
 * @out: the slice device
 *
 * Return: 0, -ERANGE when @off is not inside @base, or -ENOMEM.
 */
int refs_slicedev_create(struct refs_dev *base, u64 off, struct refs_dev **out)
{
	return refs_slicedev_range(base, off, off < base->size ?
				   base->size - off : 0, out);
}

/*
 * refs_slicedev_range() - like refs_slicedev_create(), limited to @len
 * bytes (a partition); the range must lie inside @base.
 */
int refs_slicedev_range(struct refs_dev *base, u64 off, u64 len,
			struct refs_dev **out)
{
	struct refs_dev *dev;
	struct slice *sl;

	if (off >= base->size || !len || len > base->size - off) {
		refs_dev_put(base);
		return -ERANGE;
	}
	dev = refs_zalloc(sizeof(*dev));
	sl = refs_zalloc(sizeof(*sl));
	if (!dev || !sl) {
		refs_free(dev);
		refs_free(sl);
		refs_dev_put(base);
		return -ENOMEM;
	}
	sl->base = base;
	sl->off = off;
	dev->ops = base->writable && base->ops->write && base->ops->flush ?
		   &slicedev_rw_ops : &slicedev_ops;
	dev->writable = dev->ops == &slicedev_rw_ops;
	dev->priv = sl;
	dev->size = len;
	*out = dev;
	return 0;
}

/*
 * Views of a mirror's copies (spec 056 FR-026 to FR-028): read-only, and
 * read with O_DIRECT where the view is a block device, because its page
 * cache does not see the writes made through the read-write device.
 */
#define VIEW_ALIGN	4096

struct viewdev {
	struct refs_dev dev;
	int fd;
	bool direct;
	u32 align;	/* O_DIRECT unit: the larger of VIEW_ALIGN and the lbs */
};

static int viewdev_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct viewdev *v = (struct viewdev *)dev;
	u64 start, end;
	size_t span;
	void *b;
	int ret;

	if (v->direct) {
		u64 a = v->align;

		start = off / a * a;
		end = (off + len + a - 1) / a * a;
		if (end > dev->size)
			end = dev->size;	/* a device ends on a sector */
		span = (size_t)(end - start);
		if (posix_memalign(&b, a, (span + a - 1) / a * a))
			return -ENOMEM;
	} else {
		start = off;
		span = len;
		b = buf;
	}
	ret = 0;
	{
		u8 *p = b;
		size_t left = span;
		u64 at = start;

		while (left) {
			ssize_t n = pread(v->fd, p, left, (off_t)at);

			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0) {
				ret = n < 0 ? -errno : -EIO;
				break;
			}
			p += n;
			at += (u64)n;
			left -= (size_t)n;
		}
	}
	if (v->direct) {
		if (!ret)
			memcpy(buf, (u8 *)b + (off - start), len);
		free(b);
	}
	return ret;
}

static void viewdev_release(struct refs_dev *dev)
{
	struct viewdev *v = (struct viewdev *)dev;

	close(v->fd);
	refs_free(v);
}

static const struct refs_dev_ops viewdev_ops = {
	.read = viewdev_read,
	.release = viewdev_release,
};

/**
 * refs_viewdev_open() - open a view of a mirror copy read-only (FR-026)
 * @path: a block device or a raw image file (tests)
 * @st: receives its stat, for the caller's duplicate check
 * @out: the device
 *
 * A block device must be read-only (FR-027) and is read with O_DIRECT
 * (FR-028); nothing is ever written through the device.
 *
 * Return: 0; -EPERM for a writable block device; -EINVAL for anything
 * but a block device or regular file; a negative errno.
 */
int refs_viewdev_open(const char *path, struct stat *st,
		      struct refs_dev **out)
{
	struct viewdev *v;
	int fd, ro = 0, lbs = 0, err;
	bool blk;
	u64 size;

	if (!path || !st || !out)
		return -EINVAL;
	*out = NULL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (fstat(fd, st) < 0)
		goto fail_errno;
	blk = S_ISBLK(st->st_mode);
	if (!blk && !S_ISREG(st->st_mode)) {
		close(fd);
		return -EINVAL;
	}
	if (blk) {
		if (ioctl(fd, BLKROGET, &ro) < 0 ||
		    ioctl(fd, BLKGETSIZE64, &size) < 0 ||
		    ioctl(fd, BLKSSZGET, &lbs) < 0)
			goto fail_errno;
		if (!ro) {
			close(fd);
			return -EPERM;
		}
		/* O_DIRECT on the same file: no check-then-reopen race */
		if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_DIRECT) < 0)
			goto fail_errno;
	} else {
		size = (u64)st->st_size;
	}
	v = refs_zalloc(sizeof(*v));
	if (!v) {
		close(fd);
		return -ENOMEM;
	}
	v->dev.ops = &viewdev_ops;
	v->dev.size = size;
	v->fd = fd;
	v->direct = blk;
	v->align = lbs > VIEW_ALIGN ? (u32)lbs : VIEW_ALIGN;
	*out = &v->dev;
	return 0;

fail_errno:
	err = -errno;
	close(fd);
	return err;
}

/**
 * refs_slicedev_where() - where a slice lies in a plain file device
 * @dev: a device from refs_slicedev_create() or refs_slicedev_range()
 * @off: receives the slice's offset in its base
 * @base_size: receives the base's size
 *
 * Return: 0, or -EINVAL when @dev is not a slice of a plain file or block
 * device (a container image: views cannot follow its mapping).
 */
int refs_slicedev_where(const struct refs_dev *dev, u64 *off, u64 *base_size)
{
	const struct slice *sl;

	if (!dev || (dev->ops != &slicedev_ops && dev->ops != &slicedev_rw_ops))
		return -EINVAL;
	sl = dev->priv;
	if (!sl->base || (sl->base->ops != &filedev_ops &&
			  sl->base->ops != &filedev_rw_ops))
		return -EINVAL;
	*off = sl->off;
	*base_size = sl->base->size;
	return 0;
}
