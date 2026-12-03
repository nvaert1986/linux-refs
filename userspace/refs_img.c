// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_img.c - the image layer (spec 021): detection, the virtual disk
 * device, table caches, the replayed-log overlay and parent chains. The
 * formats are in refs_vhdx.c, refs_vhd.c and refs_qcow2.c.
 *
 * Every image, parent and backing file is opened read-only; a read maps
 * the virtual range piece by piece (data in the file, zeros, the parent,
 * a compressed cluster) and fails with -EIO where a table entry cannot be
 * trusted. Nothing is ever written.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "refs_img_int.h"
#include "refs_le.h"
#include "refs_user.h"

#define IMG_DEFAULT_CACHE	(8ULL << 20)
#define IMG_MIN_PAGES		4
#define VHD_FOOTER		512

/**
 * refs_img_format_name() - a short name for messages and --partitions
 * @f: the format
 *
 * Return: the name.
 */
const char *refs_img_format_name(enum refs_img_format f)
{
	switch (f) {
	case REFS_IMG_RAW:
		return "raw";
	case REFS_IMG_VHD_FIXED:
		return "fixed VHD";
	case REFS_IMG_VHD_DYNAMIC:
		return "dynamic VHD";
	case REFS_IMG_VHD_DIFF:
		return "differencing VHD";
	case REFS_IMG_VHDX:
		return "VHDX";
	case REFS_IMG_VHDX_DIFF:
		return "differencing VHDX";
	case REFS_IMG_QCOW2:
		return "qcow2";
	}
	return "unknown";
}

/**
 * img_fail() - record why an open failed
 * @o: the open
 * @err: the negative errno to return
 * @fmt: printf format of the reason
 *
 * Return: @err.
 */
int img_fail(struct img_open *o, int err, const char *fmt, ...)
{
	va_list ap;

	if (o->info && !o->info->msg[0]) {
		va_start(ap, fmt);
		vsnprintf(o->info->msg, sizeof(o->info->msg), fmt, ap);
		va_end(ap);
	}
	return err;
}

/**
 * img_guid_text() - a GUID as Windows prints it, lowercase, no braces
 * @g: 16 bytes as stored (the first three fields little-endian)
 * @out: at least 37 bytes
 */
void img_guid_text(const u8 *g, char *out)
{
	snprintf(out, 37, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		 refs_le32(g), refs_le16(g + 4), refs_le16(g + 6), g[8], g[9],
		 g[10], g[11], g[12], g[13], g[14], g[15]);
}

/**
 * img_utf16() - a UTF-16 path from an image as UTF-8
 * @s: the code units
 * @units: their number (a NUL unit ends the string early)
 * @be: big-endian units (VHD's parent name) instead of little-endian
 * @out: destination, NUL-terminated
 * @outlen: its size
 *
 * Return: 0, or -EINVAL for a broken surrogate pair, a NUL-free string
 * that does not fit or an empty string.
 */
int img_utf16(const u8 *s, u32 units, bool be, char *out, size_t outlen)
{
	size_t n = 0;
	u32 i, c, lo;

	for (i = 0; i < units; i++) {
		c = be ? img_be16(s + 2 * i) : refs_le16(s + 2 * i);
		if (!c)
			break;
		if (c >= 0xD800 && c < 0xDC00) {
			if (++i >= units)
				return -EINVAL;
			lo = be ? img_be16(s + 2 * i) : refs_le16(s + 2 * i);
			if (lo < 0xDC00 || lo >= 0xE000)
				return -EINVAL;
			c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
		} else if (c >= 0xDC00 && c < 0xE000) {
			return -EINVAL;
		}
		if (n + 5 > outlen)
			return -EINVAL;
		if (c < 0x80) {
			out[n++] = (char)c;
		} else if (c < 0x800) {
			out[n++] = (char)(0xC0 | c >> 6);
			out[n++] = (char)(0x80 | (c & 0x3F));
		} else if (c < 0x10000) {
			out[n++] = (char)(0xE0 | c >> 12);
			out[n++] = (char)(0x80 | (c >> 6 & 0x3F));
			out[n++] = (char)(0x80 | (c & 0x3F));
		} else {
			out[n++] = (char)(0xF0 | c >> 18);
			out[n++] = (char)(0x80 | (c >> 12 & 0x3F));
			out[n++] = (char)(0x80 | (c >> 6 & 0x3F));
			out[n++] = (char)(0x80 | (c & 0x3F));
		}
	}
	out[n] = 0;
	return n ? 0 : -EINVAL;
}

/* ---- the replayed-log overlay (VHDX) ---- */

static u32 ov_find(const struct img *im, u64 off)
{
	u32 lo = 0, hi = im->nov;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (im->ov[mid].off < off)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/**
 * img_ov_add() - put one replayed 4 KiB sector over the file
 * @im: the image
 * @off: file offset, a multiple of 4096
 * @data: 4096 bytes, or NULL for zeros
 *
 * Sectors are collected in the order of the replay and sorted once by
 * img_ov_finish() (a later sector for the same offset wins).
 *
 * Return: 0 or -ENOMEM.
 */
int img_ov_add(struct img *im, u64 off, const u8 *data)
{
	struct img_ov_sector *n;
	u8 *copy = NULL;

	if (data) {
		copy = malloc(4096);
		if (!copy)
			return -ENOMEM;
		memcpy(copy, data, 4096);
	}
	n = realloc(im->ov, (im->nov + 1) * sizeof(*n));
	if (!n) {
		free(copy);
		return -ENOMEM;
	}
	im->ov = n;
	n[im->nov].off = off;
	n[im->nov].data = copy;
	n[im->nov].seq = im->nov;
	im->nov++;
	return 0;
}

static int ov_cmp(const void *a, const void *b)
{
	const struct img_ov_sector *x = a, *y = b;

	if (x->off != y->off)
		return x->off < y->off ? -1 : 1;
	return x->seq < y->seq ? -1 : x->seq > y->seq;
}

/**
 * img_ov_finish() - sort the replayed sectors; the last one per offset
 *	stays
 * @im: the image
 *
 * Return: 0.
 */
int img_ov_finish(struct img *im)
{
	u32 i, n = 0;

	if (!im->nov)
		return 0;
	qsort(im->ov, im->nov, sizeof(*im->ov), ov_cmp);
	for (i = 0; i < im->nov; i++) {
		if (i + 1 < im->nov && im->ov[i + 1].off == im->ov[i].off) {
			free(im->ov[i].data);	/* replaced by a later one */
			continue;
		}
		im->ov[n++] = im->ov[i];
	}
	im->nov = n;
	return 0;
}

/**
 * img_fread() - read bytes of the image file as the format sees them
 * @im: the image
 * @off: file offset
 * @buf: destination
 * @len: bytes
 *
 * Bytes past the real end of the file but inside @im->fsize (a replayed
 * log extended it) read as zeros; replayed log sectors are laid over.
 *
 * Return: 0, -EIO outside @im->fsize, or the file's error.
 */
int img_fread(struct img *im, u64 off, void *buf, size_t len)
{
	u64 real = im->file->size, end;
	u8 *p = buf;
	u32 i;
	int ret;

	if (!len)
		return 0;
	if (check_add_overflow(off, (u64)len, &end) || end > im->fsize)
		return -EIO;
	if (off < real) {
		size_t n = (size_t)img_min(len, real - off);

		ret = refs_dev_read(im->file, off, p, n);
		if (ret)
			return ret == -ERANGE ? -EIO : ret;
		if (n < len)
			memset(p + n, 0, len - n);
	} else {
		memset(p, 0, len);
	}
	if (!im->nov)
		return 0;
	for (i = ov_find(im, off & ~4095ULL); i < im->nov; i++) {
		u64 s = im->ov[i].off, a, b;

		if (s >= end)
			break;
		a = img_max(s, off);
		b = img_min(s + 4096, end);
		if (a >= b)
			continue;
		if (im->ov[i].data)
			memcpy(p + (a - off), im->ov[i].data + (a - s), b - a);
		else
			memset(p + (a - off), 0, b - a);
	}
	return 0;
}

/* ---- table cache ---- */

/**
 * img_tc_init() - set up the table cache
 * @im: the image
 * @budget: bytes for it (0: the default)
 *
 * Return: 0 or -ENOMEM.
 */
int img_tc_init(struct img *im, u64 budget)
{
	u64 n = (budget ? budget : IMG_DEFAULT_CACHE) / IMG_TC_PAGE;

	if (n < IMG_MIN_PAGES)
		n = IMG_MIN_PAGES;
	if (n > 4096)
		n = 4096;
	im->tc = calloc(n, sizeof(*im->tc));
	if (!im->tc)
		return -ENOMEM;
	im->ntc = (u32)n;
	return 0;
}

static struct img_tc_page *tc_page(struct img *im, u64 poff, int *err)
{
	struct img_tc_page *pg, *victim = NULL;
	u64 len;
	u32 i;

	for (i = 0; i < im->ntc; i++) {
		pg = &im->tc[i];
		if (pg->valid && pg->off == poff) {
			pg->used = ++im->tc_clock;
			return pg;
		}
		if (!victim || !pg->valid ||
		    (victim->valid && pg->used < victim->used))
			victim = pg;
	}
	if (!victim->data) {
		victim->data = malloc(IMG_TC_PAGE);
		if (!victim->data) {
			*err = -ENOMEM;
			return NULL;
		}
	}
	victim->valid = false;
	len = img_min(IMG_TC_PAGE, im->fsize - poff);
	*err = img_fread(im, poff, victim->data, (size_t)len);
	if (*err)
		return NULL;
	if (len < IMG_TC_PAGE)
		memset(victim->data + len, 0, IMG_TC_PAGE - len);
	victim->off = poff;
	victim->valid = true;
	victim->used = ++im->tc_clock;
	return victim;
}

/**
 * img_tc_read() - read table or bitmap bytes through the cache
 * @im: the image (its lock held, or still being opened)
 * @off: file offset
 * @buf: destination
 * @len: bytes
 *
 * Return: 0, -EIO when the range is not inside the file, -ENOMEM.
 */
int img_tc_read(struct img *im, u64 off, void *buf, size_t len)
{
	u8 *p = buf;
	u64 end;
	int err = 0;

	if (check_add_overflow(off, (u64)len, &end) || end > im->fsize)
		return -EIO;
	while (len) {
		u64 poff = off & ~(u64)(IMG_TC_PAGE - 1);
		size_t in = (size_t)(off - poff);
		size_t n = img_min(len, IMG_TC_PAGE - in);
		struct img_tc_page *pg = tc_page(im, poff, &err);

		if (!pg)
			return err;
		memcpy(p, pg->data + in, n);
		p += n;
		off += n;
		len -= n;
	}
	return 0;
}

/* ---- the virtual disk device ---- */

static int read_parent(struct img *im, u64 off, u8 *p, u64 len)
{
	u64 psize = im->parent ? im->parent->size : 0, n = 0;
	int ret;

	if (off < psize) {
		n = img_min(len, psize - off);
		ret = refs_dev_read(im->parent, off, p, (size_t)n);
		if (ret)
			return ret == -ERANGE ? -EIO : ret;
	}
	if (n < len)	/* a smaller or missing parent reads as zeros */
		memset(p + n, 0, len - n);
	return 0;
}

static int read_comp(struct img *im, const struct img_ext *e, u64 off, u8 *p,
		     u64 len)
{
	int ret;

	if (!im->cbuf_valid || im->cbuf_voff != e->cbase) {
		im->cbuf_valid = false;
		ret = im->ops->inflate(im, e, im->cbuf);
		if (ret)
			return ret;
		im->cbuf_valid = true;
		im->cbuf_voff = e->cbase;
	}
	if (off < e->cbase || off - e->cbase + len > im->csize)
		return -EIO;
	memcpy(p, im->cbuf + (off - e->cbase), len);
	return 0;
}

static int img_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct img *im = dev->priv;
	struct img_ext e;
	u8 *p = buf;
	int ret = 0;

	pthread_mutex_lock(&im->lock);
	while (len) {
		memset(&e, 0, sizeof(e));
		ret = im->ops->map(im, off, len, &e);
		if (ret)
			break;
		if (!e.len || e.len > len) {
			ret = -EIO;
			break;
		}
		switch (e.kind) {
		case IMG_DATA:
			ret = img_fread(im, e.foff, p, (size_t)e.len);
			break;
		case IMG_ZERO:
			memset(p, 0, e.len);
			break;
		case IMG_PARENT:
			ret = read_parent(im, off, p, e.len);
			break;
		case IMG_COMP:
			ret = im->cbuf ? read_comp(im, &e, off, p, e.len) :
			      -EIO;
			break;
		default:
			ret = -EIO;
		}
		if (ret)
			break;
		p += e.len;
		off += e.len;
		len -= (size_t)e.len;
	}
	pthread_mutex_unlock(&im->lock);
	return ret;
}

/**
 * img_destroy() - free an image, its format state, parent and file
 * @im: the image, may be NULL
 */
void img_destroy(struct img *im)
{
	u32 i;

	if (!im)
		return;
	if (im->ops && im->ops->release)
		im->ops->release(im);
	refs_dev_put(im->parent);
	refs_dev_put(im->file);
	for (i = 0; i < im->ntc; i++)
		free(im->tc[i].data);
	free(im->tc);
	for (i = 0; i < im->nov; i++)
		free(im->ov[i].data);
	free(im->ov);
	free(im->cbuf);
	pthread_mutex_destroy(&im->lock);
	free(im);
}

static void img_release(struct refs_dev *dev)
{
	img_destroy(dev->priv);
}

static const struct refs_dev_ops img_dev_ops = {
	.read = img_read,
	.release = img_release,
};

/**
 * img_create() - the common part of an image
 * @file: the image file; owned by the image from now on, also on failure
 * @o: the open (its cache budget)
 * @ops: the format
 * @fmt: format state; released through @ops->release, also on failure
 * @vsize: virtual disk size (set later by the format if 0)
 * @out: the image
 *
 * Return: 0 or -ENOMEM.
 */
int img_create(struct refs_dev *file, struct img_open *o,
	       const struct img_ops *ops, void *fmt, u64 vsize,
	       struct img **out)
{
	struct img *im = calloc(1, sizeof(*im));

	*out = NULL;
	if (!im) {
		struct img tmp = { .ops = ops, .fmt = fmt };

		if (ops->release)
			ops->release(&tmp);
		refs_dev_put(file);
		return -ENOMEM;
	}
	pthread_mutex_init(&im->lock, NULL);
	im->file = file;
	im->fsize = file->size;
	im->ops = ops;
	im->fmt = fmt;
	im->dev.ops = &img_dev_ops;
	im->dev.priv = im;
	im->dev.size = vsize;
	if (img_tc_init(im, o->opts ? o->opts->cache_bytes / 8 : 0)) {
		img_destroy(im);
		return -ENOMEM;
	}
	*out = im;
	return 0;
}

/* ---- parents ---- */

static void to_posix(char *s)
{
	for (; *s; s++)
		if (*s == '\\')
			*s = '/';
}

static const char *base_name(const char *s)
{
	const char *b = strrchr(s, '/');

	return b ? b + 1 : s;
}

/*
 * A Windows path that names a drive or a volume ("C:\...", "\\?\...",
 * "\\server\..."): only its file name can be used here.
 */
static bool win_absolute(const char *s)
{
	return (s[0] && s[1] == ':') || (s[0] == '\\' && s[1] == '\\');
}

/**
 * img_parent_given() - the user named this level's parent (--parent)
 * @o: the child's open
 *
 * Return: true when a parent path was given for @o's depth.
 */
bool img_parent_given(const struct img_open *o)
{
	return o->opts && o->depth < o->opts->nparents &&
	       o->opts->parents[o->depth];
}

/* The real path of the child image's folder, or false */
static bool child_folder(const struct img_open *o, char *real_dir)
{
	char dir[PATH_MAX];
	const char *slash;

	if (!o->path)
		return false;
	slash = strrchr(o->path, '/');
	if (slash)
		snprintf(dir, sizeof(dir), "%.*s", (int)(slash - o->path) ?
			 (int)(slash - o->path) : 1, o->path);
	else
		snprintf(dir, sizeof(dir), ".");
	return !!realpath(dir, real_dir);
}

/* A ".." component anywhere in @p */
static bool has_dotdot(const char *p)
{
	const char *c = p;

	while (*c) {
		const char *end = strchr(c, '/');
		size_t len = end ? (size_t)(end - c) : strlen(c);

		if (len == 2 && c[0] == '.' && c[1] == '.')
			return true;
		c += len;
		while (*c == '/')
			c++;
	}
	return false;
}

/*
 * A stored candidate (from img_parent_paths()) in the child's folder or
 * below, decided from the text alone so that refusing it reveals nothing
 * about the host (review N9): no ".." in the part below the folder, and an
 * absolute one must name the folder's real path
 */
static bool cand_inside(const struct img_open *o, const char *real_dir,
			const char *cand)
{
	const char *slash = o->path ? strrchr(o->path, '/') : NULL;
	size_t dl = slash ? (size_t)(slash - o->path) : 0, rl = strlen(real_dir);

	if (cand[0] == '/' && (!slash || strncmp(cand, o->path, dl))) {
		if (strncmp(cand, real_dir, rl) || (rl > 1 && cand[rl] != '/'))
			return false;
		return !has_dotdot(cand + rl);
	}
	if (slash) {
		if (strncmp(cand, o->path, dl) || cand[dl] != '/')
			return false;
		return !has_dotdot(cand + dl + 1);
	}
	return !has_dotdot(cand);
}

/*
 * The open file @fd really lies in @real_dir or below: its own path, from
 * /proc/self/fd (no second lookup by name; review N10).
 *
 * Return: 1 inside, 0 outside, -1 when /proc/self/fd cannot be read.
 */
static int fd_inside(int fd, const char *real_dir)
{
	char link[64], real[PATH_MAX];
	size_t rl = strlen(real_dir);
	ssize_t n;

	snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
	n = readlink(link, real, sizeof(real) - 1);
	if (n <= 0)
		return -1;
	real[n] = 0;
	if (rl == 1)
		return real[0] == '/';
	return !strncmp(real, real_dir, rl) && real[rl] == '/';
}

enum { CAND_NONE, CAND_OUTSIDE, CAND_NO_PROC };

/*
 * Open the candidate @cand for reading only when it is a regular file in
 * @real_dir or below. It is opened first with O_PATH, which runs no
 * driver's open (review R1: a name that leads to a device, a terminal or
 * a FIFO opens none of them); its type and place are checked on that fd,
 * and the same file is then opened for reading through /proc/self/fd.
 *
 * Return: the fd, or -1 with @why set (not there or not a file, outside,
 * or no /proc).
 */
static int open_inside(const char *cand, const char *real_dir, int *why)
{
	char link[64];
	struct stat st, st2;
	int pfd, fd, in;

	*why = CAND_NONE;
	pfd = open(cand, O_PATH | O_CLOEXEC);
	if (pfd < 0)
		return -1;
	if (fstat(pfd, &st) || !S_ISREG(st.st_mode)) {
		close(pfd);
		return -1;
	}
	in = fd_inside(pfd, real_dir);
	if (in != 1) {
		*why = in < 0 ? CAND_NO_PROC : CAND_OUTSIDE;
		close(pfd);
		return -1;
	}
	snprintf(link, sizeof(link), "/proc/self/fd/%d", pfd);
	fd = open(link, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
	close(pfd);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st2) || !S_ISREG(st2.st_mode) ||
	    st2.st_dev != st.st_dev || st2.st_ino != st.st_ino) {
		close(fd);
		return -1;
	}
	return fd;
}

/**
 * img_parent_paths() - where a parent may be, in the order to try
 * @o: the child's open (its path)
 * @stored: the path the child stores (UTF-8)
 * @windows: @stored is a Windows path ("\" separators)
 * @out: candidates
 * @max: room in @out
 *
 * A relative path is taken relative to the child's folder; a Windows
 * absolute path gives only its file name; a POSIX absolute path is tried
 * as stored. Last always: the file name alone in the child's folder.
 * Nothing else is searched.
 *
 * Return: the number of candidates.
 */
int img_parent_paths(const struct img_open *o, const char *stored,
		     bool windows, struct img_path *out, u32 max)
{
	char s[4096], dir[4096];
	const char *slash;
	u32 n = 0;
	int len;

	size_t sl = strlen(stored);

	if (!o->path || !sl || sl >= sizeof(s) || max < 2)
		return 0;
	memcpy(s, stored, sl + 1);
	slash = strrchr(o->path, '/');
	if (slash) {
		len = (int)(slash - o->path);
		snprintf(dir, sizeof(dir), "%.*s", len, o->path);
	} else {
		dir[0] = '.';
		dir[1] = 0;
	}
	if (windows && win_absolute(s)) {
		to_posix(s);
	} else {
		if (windows)
			to_posix(s);
		if (s[0] == '/')
			snprintf(out[n++].p, 4096, "%s", s);
		else if (snprintf(out[n].p, 4096, "%s/%s", dir, s) < 4096)
			n++;
	}
	if (snprintf(out[n].p, 4096, "%s/%s", dir, base_name(s)) < 4096 &&
	    (!n || strcmp(out[n].p, out[n - 1].p)))
		n++;
	return (int)n;
}

static int img_open_path(const char *path, struct img_open *o,
			 struct refs_dev **out);
static int img_open_fd(int fd, struct img_open *o, struct refs_dev **out);

/**
 * img_open_parent() - open the parent of the image of @o
 * @o: the child's open
 * @cands: paths to try in order (from img_parent_paths())
 * @ncand: their number
 * @raw: open the parent as raw, without detection
 * @out: the parent's virtual disk
 * @pinfo: the parent's info (its format and identity, for the child's
 *	check)
 *
 * A path given with --parent for this depth wins over @cands. The parent
 * is opened through the image layer again, one level deeper.
 *
 * Return: 0, or a negative errno with the reason in @o->info->msg.
 */
int img_open_parent(struct img_open *o, const char *const *cands, u32 ncand,
		    bool raw, struct refs_dev **out,
		    struct refs_img_info *pinfo)
{
	struct img_open po;
	const char *given = NULL;
	char real_dir[PATH_MAX];
	bool outside = false, no_proc = false;
	u32 i;
	int ret;

	*out = NULL;
	if (o->depth + 1 >= REFS_IMG_MAX_DEPTH)
		return img_fail(o, -ELOOP,
				"chain of parents deeper than %d",
				REFS_IMG_MAX_DEPTH);
	if (o->opts && o->depth < o->opts->nparents)
		given = o->opts->parents[o->depth];
	memset(pinfo, 0, sizeof(*pinfo));
	po = *o;
	po.depth = o->depth + 1;
	po.raw = raw;
	po.info = pinfo;
	if (given) {
		po.path = given;
		ret = img_open_path(given, &po, out);
		goto done;
	}
	/*
	 * A path stored in an image is followed only into the image's own
	 * folder or below (owner 2026-11-27; review findings 2 and 17, N1),
	 * for every format: checked first from the text, then on the one open
	 * file (no check-then-open race, N10), which is then read
	 */
	if (!child_folder(o, real_dir))
		return img_fail(o, -ENOENT, "the image's folder cannot be resolved");
	for (i = 0; i < ncand; i++) {
		int fd, why;

		if (!cand_inside(o, real_dir, cands[i])) {
			outside = true;
			continue;
		}
		/*
		 * A name in the folder that resolves outside it (a symbolic
		 * link) is answered as "not found", like a missing file, so the
		 * message does not tell whether its target exists (review R6)
		 */
		fd = open_inside(cands[i], real_dir, &why);
		no_proc = no_proc || why == CAND_NO_PROC;
		if (fd < 0)
			continue;
		po.path = cands[i];
		ret = img_open_fd(fd, &po, out);
		goto done;
	}
	if (no_proc)
		return img_fail(o, -EOPNOTSUPP,
				"a stored parent path is checked through /proc/self/fd, which is not available here (mount /proc, or give the parent with --parent)");
	if (outside)
		return img_fail(o, -EOPNOTSUPP,
				"a stored parent path lies outside the image's folder (give it with --parent)");
	return img_fail(o, -ENOENT,
			"parent not found in the image's folder%s%s (give --parent)",
			ncand ? ": " : "", ncand ? cands[0] : "");
done:
	if (ret)
		return img_fail(o, ret, "parent %s: %s", po.path,
				pinfo->msg[0] ? pinfo->msg : strerror(-ret));
	return 0;
}

/* ---- detection ---- */

static bool vhd_footer_ok(const u8 *f)
{
	u32 sum = 0, i;

	if (memcmp(f, "conectix", 8))
		return false;
	for (i = 0; i < VHD_FOOTER; i++)
		if (i < 64 || i >= 68)
			sum += f[i];
	return ~sum == img_be32(f + 64);
}

static int open_fixed_vhd(struct refs_dev *file, struct img_open *o,
			  const u8 *f, struct refs_dev **out)
{
	u64 size = img_be64(f + 48);

	if (!size || size > file->size - VHD_FOOTER || size % 512) {
		refs_dev_put(file);	/* owned here, as on every other path */
		return img_fail(o, -REFS_EFSCORRUPTED,
				"fixed VHD: disk size %llu does not fit the file",
				(unsigned long long)size);
	}
	o->info->format = REFS_IMG_VHD_FIXED;
	o->info->vsize = size;
	memcpy(o->info->id, f + 68, 16);
	o->info->has_id = true;
	return refs_slicedev_range(file, 0, size, out);
}

static int detect(struct refs_dev *file, struct img_open *o,
		  struct refs_dev **out)
{
	u8 head[512], tail[VHD_FOOTER];
	int ret;

	if (o->raw || (!o->depth && o->opts && o->opts->raw))
		goto raw;
	if (file->size >= 4) {
		/* a signature in a file too short for its format is refused
		 * by the format, never read as raw (spec 021 Story 4)
		 */
		memset(head, 0, sizeof(head));
		ret = refs_dev_read(file, 0, head,
				    (size_t)img_min(sizeof(head), file->size));
		if (ret)
			goto fail;
		if (!memcmp(head, "vhdxfile", 8))
			return refs_vhdx_open(file, o, out);
		if (!memcmp(head, "QFI\xfb", 4))
			return refs_qcow2_open(file, o, out);
		if (vhd_footer_ok(head) && (img_be32(head + 60) == 3 ||
					    img_be32(head + 60) == 4))
			return refs_vhd_open(file, o, out);
	}
	if (file->size >= 2 * VHD_FOOTER) {
		ret = refs_dev_read(file, file->size - VHD_FOOTER, tail,
				    sizeof(tail));
		if (ret)
			goto fail;
		if (vhd_footer_ok(tail)) {
			switch (img_be32(tail + 60)) {
			case 2:
				return open_fixed_vhd(file, o, tail, out);
			case 3:
			case 4:
				return refs_vhd_open(file, o, out);
			}
		}
	}
raw:
	o->info->format = REFS_IMG_RAW;
	o->info->vsize = file->size;
	*out = file;
	return 0;
fail:
	refs_dev_put(file);
	return img_fail(o, ret, "cannot read the image");
}

static int img_open_at(struct refs_dev *file, struct img_open *o,
		       struct refs_dev **out)
{
	struct refs_img_info *info = o->info;
	int ret;

	*out = NULL;
	ret = detect(file, o, out);
	if (ret)
		return ret;
	info->depth = info->depth ? info->depth : 1;
	info->chain[0] = info->format;
	return 0;
}

/*
 * Open the image in @fd (owned from now on) as level @o->depth: the loop
 * check by device and inode, then the image layer
 */
static int img_open_fd(int fd, struct img_open *o, struct refs_dev **out)
{
	struct img_id *ids;
	struct refs_dev *file = NULL;	/* gcc -flto cannot see it is set */
	struct stat st;
	u32 i;
	int ret;

	if (fstat(fd, &st)) {
		ret = -errno;
		close(fd);
		return img_fail(o, ret, "%s", strerror(-ret));
	}
	for (i = 0; i < o->ids->n; i++)
		if (o->ids->id[i].dev == st.st_dev &&
		    o->ids->id[i].ino == st.st_ino) {
			close(fd);
			return img_fail(o, -ELOOP,
					"the chain of parents loops");
		}
	ids = realloc(o->ids->id, (o->ids->n + 1) * sizeof(*ids));
	if (!ids) {
		close(fd);
		return -ENOMEM;
	}
	ids[o->ids->n].dev = st.st_dev;
	ids[o->ids->n].ino = st.st_ino;
	o->ids->id = ids;
	o->ids->n++;
	ret = refs_filedev_from_fd(fd, &file);
	if (ret)
		return img_fail(o, ret, "%s", ret == -EINVAL ?
				"not a file or block device" : strerror(-ret));
	return img_open_at(file, o, out);
}

static int img_open_path(const char *path, struct img_open *o,
			 struct refs_dev **out)
{
	/* O_NONBLOCK: a FIFO given as the image must not block the open */
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);

	if (fd < 0)
		return img_fail(o, -errno, "%s", strerror(errno));
	return img_open_fd(fd, o, out);
}

static void merge_chain(struct refs_img_info *info,
			const struct refs_img_info *pinfo)
{
	u32 i;

	info->depth = 1 + pinfo->depth;
	for (i = 0; i < pinfo->depth && i + 1 < REFS_IMG_MAX_DEPTH; i++)
		info->chain[i + 1] = pinfo->chain[i];
}

/**
 * refs_img_open() - open an image file as its virtual disk
 * @path: the image (a file or block device)
 * @opts: options, may be NULL
 * @out: the virtual disk; release it with refs_dev_put()
 * @info: what was found (filled also on failure: @info->msg)
 *
 * Return: 0, or a negative errno with the reason in @info->msg.
 */
int refs_img_open(const char *path, const struct refs_img_opts *opts,
		  struct refs_dev **out, struct refs_img_info *info)
{
	struct img_ids ids = { 0 };
	struct img_open o = {
		.opts = opts, .path = path, .ids = &ids, .info = info
	};
	int ret;

	memset(info, 0, sizeof(*info));
	*out = NULL;
	ret = img_open_path(path, &o, out);
	free(ids.id);
	return ret;
}

/**
 * refs_img_open_dev() - like refs_img_open() for an already opened file
 * @file: the image file; owned by the result from now on, also on failure
 * @path: its path for finding parents, or NULL (then parents are refused)
 * @opts: options, may be NULL
 * @out: the virtual disk
 * @info: what was found
 *
 * Return: 0, or a negative errno with the reason in @info->msg.
 */
int refs_img_open_dev(struct refs_dev *file, const char *path,
		      const struct refs_img_opts *opts, struct refs_dev **out,
		      struct refs_img_info *info)
{
	struct img_ids ids = { 0 };
	struct img_open o = {
		.opts = opts, .path = path, .ids = &ids, .info = info
	};
	struct stat st;
	int ret;

	*out = NULL;
	memset(info, 0, sizeof(*info));
	if (path && !stat(path, &st)) {
		ids.id = malloc(sizeof(*ids.id));
		if (!ids.id) {
			refs_dev_put(file);
			return -ENOMEM;
		}
		ids.id[0].dev = st.st_dev;
		ids.id[0].ino = st.st_ino;
		ids.n = 1;
	}
	ret = img_open_at(file, &o, out);
	free(ids.id);
	return ret;
}

/**
 * img_info_chain() - add a parent's chain to its child's info
 * @info: the child's
 * @pinfo: the parent's
 */
void img_info_chain(struct refs_img_info *info,
		    const struct refs_img_info *pinfo)
{
	merge_chain(info, pinfo);
}
