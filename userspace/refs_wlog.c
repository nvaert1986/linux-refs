// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wlog.c - the writer of the crash harness' write log (spec 029 part
 * F, T023; see refs_wlog.h). Userspace test tooling only.
 *
 * Choices that are not spec text:
 *  - the log is one file: a 32-byte header, then records of 32 bytes each
 *    followed by their data, all little-endian;
 *  - every record carries a sequence number and a CRC-32 (the IEEE one of
 *    zlib) over its first 28 bytes and its data, so that a reader finds the
 *    end of a log whose writer was killed in the middle of a record: it
 *    stops at the first record that is short, out of sequence or fails its
 *    CRC and treats everything before as the log;
 *  - a record is handed to the kernel in one writev() on an O_APPEND file,
 *    under a mutex, so records never interleave; the page cache survives
 *    the death of the process, so a SIGKILL loses at most the record being
 *    written (the plan's side file with data hashes is not used: the data
 *    is inline and checked by the CRC);
 *  - the time of a record is CLOCK_REALTIME in nanoseconds: the executor's
 *    ops.json uses the same clock (time.time_ns()), which is how the
 *    harness tells which operations had returned before a cut.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "refs_wlog.h"

struct refs_wlog {
	int fd;
	u32 seq;
	pthread_mutex_t lock;
};

static u32 crc_table[256];
static pthread_once_t crc_once = PTHREAD_ONCE_INIT;

static void crc_init(void)
{
	u32 i, k;

	for (i = 0; i < 256; i++) {
		u32 c = i;

		for (k = 0; k < 8; k++)
			c = (c & 1) ? 0xEDB88320U ^ (c >> 1) : c >> 1;
		crc_table[i] = c;
	}
}

/**
 * refs_wlog_crc32() - CRC-32 (IEEE 802.3, the one of zlib and Python)
 * @crc: the running value, 0 at the start
 * @buf: the bytes
 * @len: their number
 *
 * Return: the new value.
 */
u32 refs_wlog_crc32(u32 crc, const void *buf, size_t len)
{
	const u8 *p = buf;

	pthread_once(&crc_once, crc_init);
	crc = ~crc;
	while (len--)
		crc = crc_table[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
	return ~crc;
}

static void put_le32(u8 *p, u32 v)
{
	p[0] = v & 0xFF;
	p[1] = (v >> 8) & 0xFF;
	p[2] = (v >> 16) & 0xFF;
	p[3] = v >> 24;
}

static void put_le64(u8 *p, u64 v)
{
	put_le32(p, (u32)v);
	put_le32(p + 4, (u32)(v >> 32));
}

static u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
}

/* write all of the vector; a short write is continued */
static int write_all(int fd, struct iovec *iov, int cnt)
{
	while (cnt) {
		ssize_t n = writev(fd, iov, cnt);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;
		while (cnt && (size_t)n >= iov->iov_len) {
			n -= (ssize_t)iov->iov_len;
			iov++;
			cnt--;
		}
		if (cnt) {
			iov->iov_base = (u8 *)iov->iov_base + n;
			iov->iov_len -= (size_t)n;
		}
	}
	return 0;
}

/**
 * refs_wlog_open() - create a log
 * @path: the log file; it must not exist (a log is evidence: remove an
 *	old one on purpose)
 * @image_size: size in bytes of the image the log belongs to, 0 if unknown
 * @sector_size: the sector size that a torn write is cut at (512 or 4096)
 * @out: the log
 *
 * Return: 0, -EEXIST when the file exists, -EINVAL, or another -errno.
 */
int refs_wlog_open(const char *path, u64 image_size, u32 sector_size,
		   struct refs_wlog **out)
{
	struct refs_wlog *l;
	u8 hdr[REFS_WLOG_HDR_LEN];
	struct iovec iov = { hdr, sizeof(hdr) };
	int ret;

	if (!path || !out || !sector_size)
		return -EINVAL;
	l = calloc(1, sizeof(*l));
	if (!l)
		return -ENOMEM;
	l->fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC,
		     0644);
	if (l->fd < 0) {
		ret = -errno;
		free(l);
		return ret;
	}
	pthread_mutex_init(&l->lock, NULL);
	memset(hdr, 0, sizeof(hdr));
	memcpy(hdr, "RFSWLOG", 8);
	put_le32(hdr + 8, REFS_WLOG_VERSION);
	put_le32(hdr + 12, sector_size);
	put_le64(hdr + 16, image_size);
	put_le64(hdr + 24, now_ns());
	ret = write_all(l->fd, &iov, 1);
	if (ret) {
		close(l->fd);
		free(l);
		return ret;
	}
	*out = l;
	return 0;
}

static int append(struct refs_wlog *l, u8 type, u8 flags, u64 off,
		  const void *data, u32 len)
{
	u8 rec[REFS_WLOG_REC_LEN];
	struct iovec iov[2] = { { rec, sizeof(rec) }, { (void *)data, len } };
	u32 crc;
	int ret;

	if (len > REFS_WLOG_MAX_DATA)
		return -EINVAL;
	pthread_mutex_lock(&l->lock);
	memset(rec, 0, sizeof(rec));
	rec[0] = type;
	rec[1] = flags;
	put_le32(rec + 4, len);
	put_le64(rec + 8, off);
	put_le64(rec + 16, now_ns());
	put_le32(rec + 24, l->seq);
	crc = refs_wlog_crc32(0, rec, 28);
	crc = refs_wlog_crc32(crc, data, len);
	put_le32(rec + 28, crc);
	ret = write_all(l->fd, iov, len ? 2 : 1);
	if (!ret)
		l->seq++;
	pthread_mutex_unlock(&l->lock);
	return ret;
}

/**
 * refs_wlog_write() - append a write
 * @l: the log
 * @off: byte offset on the image
 * @buf: the bytes
 * @len: their number (at most REFS_WLOG_MAX_DATA)
 * @flags: 0 or REFS_WLOG_FUA (this write is durable once it completes)
 *
 * Return: 0 or a negative errno.
 */
int refs_wlog_write(struct refs_wlog *l, u64 off, const void *buf, u32 len,
		    u8 flags)
{
	return append(l, REFS_WLOG_WRITE, flags, off, buf, len);
}

/**
 * refs_wlog_flush() - append a cache flush
 * @l: the log
 *
 * Return: 0 or a negative errno.
 */
int refs_wlog_flush(struct refs_wlog *l)
{
	return append(l, REFS_WLOG_FLUSH, 0, 0, NULL, 0);
}

/**
 * refs_wlog_mark() - append a marker (text for the harness, not an event)
 * @l: the log
 * @text: the text, at most 4095 bytes
 *
 * Return: 0 or a negative errno.
 */
int refs_wlog_mark(struct refs_wlog *l, const char *text)
{
	size_t n = text ? strlen(text) : 0;

	if (n > 4095)
		return -EINVAL;
	return append(l, REFS_WLOG_MARK, 0, 0, text, (u32)n);
}

/**
 * refs_wlog_close() - close a log (the file is synced first)
 * @l: the log, or NULL
 *
 * Return: 0 or a negative errno of the sync.
 */
int refs_wlog_close(struct refs_wlog *l)
{
	int ret = 0;

	if (!l)
		return 0;
	if (fdatasync(l->fd) < 0)
		ret = -errno;
	close(l->fd);
	pthread_mutex_destroy(&l->lock);
	free(l);
	return ret;
}
