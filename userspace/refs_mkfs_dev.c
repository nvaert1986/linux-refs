// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_dev.c - the checks of mkfs.refs on its target (spec 040 part
 * B, FR-001 to FR-004). Every check runs before the first write; the
 * target is opened read-only here and for writing only afterwards, by
 * refs_mkfs_dev_open(): O_EXCL on a block device; on an image file flock
 * and an OFD write lock (F_OFD_SETLK); then the target opened is checked
 * against the one checked (device number, or device and inode, and the
 * size), so that nothing replaced it in between.
 *
 * The probe reads its bytes whole (a short read refuses), and the mount
 * table is read whole up to MTAB_MAX (a larger one refuses).
 *
 * Choices that are not spec text:
 *  - the signature probe is our own code on bytes at fixed offsets (no
 *    libblkid): it reads the first REFS_MKFS_PROBE_LEN and the last
 *    REFS_MKFS_PROBE_ZERO bytes, bytes past the end of a short target count
 *    as zero; a signature it does not know but a non-zero first or last 64
 *    KiB is "data", refused without -f like the rest;
 *  - a block device is busy when /proc/self/mountinfo names it or one of
 *    its partitions, or when its sysfs holders directory is not empty; an
 *    image file is busy when a loop device that backs it is;
 *  - a path that does not exist is created only with --size, after every
 *    check passed;
 *  - --size smaller than the existing file is refused (it would cut a
 *    volume), and --size or --sector-size on a block device is a usage
 *    error (the device decides).
 */
#include <dirent.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <linux/fs.h>

#include "refs_mkfs.h"
#include "refs_user.h"

/* The largest mount table read whole (a larger one refuses) */
#define MTAB_MAX	(1024U * 1024U)

static const char *const sig_names[] = {
	[REFS_MKFS_SIG_NONE] = "nothing recognised",
	[REFS_MKFS_SIG_REFS] = "a ReFS volume",
	[REFS_MKFS_SIG_NTFS] = "an NTFS file system",
	[REFS_MKFS_SIG_EXFAT] = "an exFAT file system",
	[REFS_MKFS_SIG_EXT] = "an ext2, ext3 or ext4 file system",
	[REFS_MKFS_SIG_XFS] = "an XFS file system",
	[REFS_MKFS_SIG_BTRFS] = "a btrfs file system",
	[REFS_MKFS_SIG_FAT] = "a FAT file system",
	[REFS_MKFS_SIG_LUKS] = "a LUKS container",
	[REFS_MKFS_SIG_SWAP] = "swap space",
	[REFS_MKFS_SIG_GPT] = "a GPT partition table",
	[REFS_MKFS_SIG_MBR] = "an MBR partition table",
	[REFS_MKFS_SIG_BITLOCKER] = "a BitLocker volume",
	[REFS_MKFS_SIG_LVM] = "an LVM physical volume",
	[REFS_MKFS_SIG_MD] = "a Linux software RAID member",
	[REFS_MKFS_SIG_F2FS] = "an F2FS file system",
	[REFS_MKFS_SIG_BCACHEFS] = "a bcachefs file system",
	[REFS_MKFS_SIG_DATA] = "data (the first or last 64 KiB of it is not zero)",
};

/**
 * refs_mkfs_sig_name() - the name of a signature for messages
 * @sig: the signature
 *
 * Return: text such as "an NTFS file system".
 */
const char *refs_mkfs_sig_name(enum refs_mkfs_sig sig)
{
	if ((unsigned int)sig >= ARRAY_SIZE(sig_names))
		return "something unknown";
	return sig_names[sig];
}

static bool all_zero(const u8 *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (p[i])
			return false;
	return true;
}

static bool at(const u8 *buf, size_t len, size_t off, const void *m, size_t n)
{
	return off + n <= len && !memcmp(buf + off, m, n);
}

/**
 * refs_mkfs_sig_find() - recognise what a target holds from its first bytes
 * @buf: the first bytes, REFS_MKFS_PROBE_LEN of them (zero past a short end)
 * @len: how many
 *
 * Return: the first signature found, REFS_MKFS_SIG_NONE for none.
 */
enum refs_mkfs_sig refs_mkfs_sig_find(const u8 *buf, size_t len)
{
	static const u8 luks[] = { 'L', 'U', 'K', 'S', 0xBA, 0xBE };
	static const u8 md_magic[] = { 0xFC, 0x4E, 0x2B, 0xA9 };
	static const u8 f2fs_magic[] = { 0x10, 0x20, 0xF5, 0xF2 };
	static const u8 bcachefs_magic[] = { 0xC6, 0x85, 0x73, 0xF6, 0x66, 0xCE,
		0x90, 0xA9, 0xD9, 0x6A, 0x60, 0xCF, 0x80, 0x3D, 0xF7, 0xEF };
	bool boot = len >= 512 && buf[510] == 0x55 && buf[511] == 0xAA;
	int i;

	if (at(buf, len, 3, "ReFS\0\0\0\0", 8) && at(buf, len, 0x10, "FSRS", 4))
		return REFS_MKFS_SIG_REFS;
	if (at(buf, len, 3, "NTFS    ", 8))
		return REFS_MKFS_SIG_NTFS;
	if (at(buf, len, 3, "EXFAT   ", 8))
		return REFS_MKFS_SIG_EXFAT;
	if (at(buf, len, 0, luks, sizeof(luks)))
		return REFS_MKFS_SIG_LUKS;
	if (at(buf, len, 0, "XFSB", 4))
		return REFS_MKFS_SIG_XFS;
	if (at(buf, len, 0x10040, "_BHRfS_M", 8))
		return REFS_MKFS_SIG_BTRFS;
	if (len >= 1082 && buf[1080] == 0x53 && buf[1081] == 0xEF)
		return REFS_MKFS_SIG_EXT;
	if (at(buf, len, 4086, "SWAPSPACE2", 10) ||
	    at(buf, len, 4086, "SWAP-SPACE", 10))
		return REFS_MKFS_SIG_SWAP;
	if (boot && (at(buf, len, 0x36, "FAT", 3) ||
		     at(buf, len, 0x52, "FAT32   ", 8)))
		return REFS_MKFS_SIG_FAT;
	if (at(buf, len, 3, "-FVE-FS-", 8))
		return REFS_MKFS_SIG_BITLOCKER;
	for (i = 0; i < 4; i++)
		if (at(buf, len, 512 * i, "LABELONE", 8))
			return REFS_MKFS_SIG_LVM;
	if (at(buf, len, 0, md_magic, 4) || at(buf, len, 4096, md_magic, 4))
		return REFS_MKFS_SIG_MD;
	if (at(buf, len, 0x400, f2fs_magic, 4))
		return REFS_MKFS_SIG_F2FS;
	if (at(buf, len, 0x1018, bcachefs_magic, 16))
		return REFS_MKFS_SIG_BCACHEFS;
	if (at(buf, len, 512, "EFI PART", 8) || at(buf, len, 4096, "EFI PART", 8))
		return REFS_MKFS_SIG_GPT;
	if (boot) {
		for (i = 0; i < 4; i++)
			if (buf[446 + 16 * i + 4])
				return REFS_MKFS_SIG_MBR;
	}
	return REFS_MKFS_SIG_NONE;
}

/**
 * refs_mkfs_sig_find_tail() - recognise what the end of a target holds
 * @tail: the last bytes of the target
 * @len: how many
 *
 * A backup GPT header in the last sector, the backup VBR of an old ReFS
 * volume (the last sector, F-VBR-026), a md 1.0 superblock (8 KiB from the
 * end, or 4 KiB from the end of a 64 KiB aligned end for 0.90).
 *
 * Return: the signature found, REFS_MKFS_SIG_NONE for none.
 */
enum refs_mkfs_sig refs_mkfs_sig_find_tail(const u8 *tail, size_t len)
{
	static const u8 md_magic[] = { 0xFC, 0x4E, 0x2B, 0xA9 };
	size_t off;

	if (len >= 512 && at(tail, len, len - 512, "EFI PART", 8))
		return REFS_MKFS_SIG_GPT;
	if (len >= 4096 && at(tail, len, len - 4096, "EFI PART", 8))
		return REFS_MKFS_SIG_GPT;
	for (off = 512; off <= 4096 && off <= len; off *= 2)
		if (at(tail, len, len - off + 3, "ReFS\0\0\0\0", 8) &&
		    at(tail, len, len - off + 0x10, "FSRS", 4))
			return REFS_MKFS_SIG_REFS;
	for (off = 4096; off <= 0x10000 && off <= len; off += 4096)
		if (at(tail, len, len - off, md_magic, 4))
			return REFS_MKFS_SIG_MD;
	return REFS_MKFS_SIG_NONE;
}

/**
 * refs_mkfs_sig_probe() - what the ends of a target hold
 * @head: the first bytes (REFS_MKFS_PROBE_LEN, zero past a short end)
 * @hlen: how many
 * @tail: the last REFS_MKFS_PROBE_ZERO bytes
 * @tlen: how many
 *
 * A known signature is named; anything else that is not zero in the first
 * or last 64 KiB is REFS_MKFS_SIG_DATA, so a format never goes over a
 * volume of a kind the probe does not know without -f.
 *
 * Return: the signature, REFS_MKFS_SIG_NONE when both ends are zero.
 */
enum refs_mkfs_sig refs_mkfs_sig_probe(const u8 *head, size_t hlen,
				       const u8 *tail, size_t tlen)
{
	enum refs_mkfs_sig sig = refs_mkfs_sig_find(head, hlen);
	size_t h = hlen < REFS_MKFS_PROBE_ZERO ? hlen : REFS_MKFS_PROBE_ZERO;

	if (sig != REFS_MKFS_SIG_NONE)
		return sig;
	sig = tail ? refs_mkfs_sig_find_tail(tail, tlen) : REFS_MKFS_SIG_NONE;
	if (sig != REFS_MKFS_SIG_NONE)
		return sig;
	if (!all_zero(head, h) || (tail && !all_zero(tail, tlen)))
		return REFS_MKFS_SIG_DATA;
	return REFS_MKFS_SIG_NONE;
}

/**
 * refs_mkfs_mountinfo_has() - is a device number in a mount table
 * @text: /proc/self/mountinfo text
 * @major: the device's major number
 * @minor: its minor number
 *
 * The third field of every line is MAJOR:MINOR.
 *
 * Return: true when a mount uses it.
 */
bool refs_mkfs_mountinfo_has(const char *text, unsigned int major,
			     unsigned int minor)
{
	const char *p = text;
	char want[48];

	snprintf(want, sizeof(want), "%u:%u", major, minor);
	while (*p) {
		const char *eol = strchr(p, '\n');
		size_t llen = eol ? (size_t)(eol - p) : strlen(p);
		char line[1024];
		char *f, *save = NULL;
		int k;

		if (llen >= sizeof(line))
			llen = sizeof(line) - 1;
		memcpy(line, p, llen);
		line[llen] = 0;
		for (k = 0, f = strtok_r(line, " ", &save); f && k < 2;
		     k++, f = strtok_r(NULL, " ", &save))
			;
		if (f && !strcmp(f, want))
			return true;
		if (!eol)
			break;
		p = eol + 1;
	}
	return false;
}

/*
 * The whole text of @path, or NULL when it cannot be read or is longer than
 * @cap (a cut mount table is no proof that nothing is mounted)
 */
static char *read_text(const char *path, size_t cap)
{
	char *buf = calloc(1, cap + 1);
	FILE *f;
	size_t n;

	if (!buf)
		return NULL;
	f = fopen(path, "r");
	if (!f) {
		free(buf);
		return NULL;
	}
	n = fread(buf, 1, cap, f);
	if (ferror(f) || (n == cap && fgetc(f) != EOF)) {
		fclose(f);
		free(buf);
		return NULL;
	}
	buf[n] = 0;
	fclose(f);
	return buf;
}

static bool dir_nonempty(const char *path)
{
	DIR *d = opendir(path);
	struct dirent *e;
	bool any = false;

	if (!d)
		return false;
	while ((e = readdir(d)))
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) {
			any = true;
			break;
		}
	closedir(d);
	return any;
}

/* Is the block device MAJ:MIN, or a partition of it, mounted or held? */
static bool dev_busy(const struct refs_mkfs_env *env, const char *mtab,
		     unsigned int major, unsigned int minor, char *why,
		     size_t whylen)
{
	char path[PATH_MAX];
	DIR *d;
	struct dirent *e;

	if (refs_mkfs_mountinfo_has(mtab, major, minor)) {
		snprintf(why, whylen, "it is mounted (device %u:%u)", major, minor);
		return true;
	}
	snprintf(path, sizeof(path), "%s/%u:%u/holders", env->sys_dev_block,
		 major, minor);
	if (dir_nonempty(path)) {
		snprintf(why, whylen, "it is held by another device (%.150s)", path);
		return true;
	}
	/* the partitions of a whole disk: subdirectories with a "partition" file */
	snprintf(path, sizeof(path), "%s/%u:%u", env->sys_dev_block, major, minor);
	d = opendir(path);
	if (!d)
		return false;
	while ((e = readdir(d))) {
		char sub[2 * PATH_MAX], *dev;
		unsigned int pj, pn;

		if (e->d_name[0] == '.')
			continue;
		snprintf(sub, sizeof(sub), "%s/%s/partition", path, e->d_name);
		if (access(sub, F_OK))
			continue;
		snprintf(sub, sizeof(sub), "%s/%s/dev", path, e->d_name);
		dev = read_text(sub, 64);
		if (!dev)
			continue;
		if (sscanf(dev, "%u:%u", &pj, &pn) == 2) {
			if (refs_mkfs_mountinfo_has(mtab, pj, pn)) {
				snprintf(why, whylen,
					 "its partition %.64s is mounted (device %u:%u)",
					 e->d_name, pj, pn);
				free(dev);
				closedir(d);
				return true;
			}
			snprintf(sub, sizeof(sub), "%s/%u:%u/holders",
				 env->sys_dev_block, pj, pn);
			if (dir_nonempty(sub)) {
				snprintf(why, whylen,
					 "its partition %.64s is held by another device",
					 e->d_name);
				free(dev);
				closedir(d);
				return true;
			}
		}
		free(dev);
	}
	closedir(d);
	return false;
}

/*
 * An image file is busy when a loop device that backs it is: the backing
 * file is the same inode (st_dev, st_ino), not the same path, so a hard
 * link, a bind mount or a renamed directory is found too
 */
static bool file_busy(const struct refs_mkfs_env *env, const char *mtab,
		      const struct stat *tst, char *why, size_t whylen)
{
	DIR *d = opendir(env->sys_block);
	struct dirent *e;

	if (!d)
		return false;
	while ((e = readdir(d))) {
		char p[PATH_MAX + 64], *back, *dev;
		struct stat bst;
		unsigned int mj, mn;

		if (strncmp(e->d_name, "loop", 4))
			continue;
		snprintf(p, sizeof(p), "%s/%s/loop/backing_file", env->sys_block,
			 e->d_name);
		back = read_text(p, PATH_MAX);
		if (!back)
			continue;
		back[strcspn(back, "\n")] = 0;
		if (stat(back, &bst) < 0 || bst.st_dev != tst->st_dev ||
		    bst.st_ino != tst->st_ino) {
			free(back);
			continue;
		}
		free(back);
		snprintf(p, sizeof(p), "%s/%s/dev", env->sys_block, e->d_name);
		dev = read_text(p, 64);
		if (dev && sscanf(dev, "%u:%u", &mj, &mn) == 2 &&
		    dev_busy(env, mtab, mj, mn, why, whylen)) {
			char tmp[512];

			snprintf(tmp, sizeof(tmp), "loop device %.64s backs it and %.200s",
				 e->d_name, why);
			snprintf(why, whylen, "%.250s", tmp);
			free(dev);
			closedir(d);
			return true;
		}
		free(dev);
	}
	closedir(d);
	return false;
}

static int msg(char *err, size_t errlen, int code, const char *fmt, ...)
	__printf(4, 5);

static int msg(char *err, size_t errlen, int code, const char *fmt, ...)
{
	va_list ap;

	if (err && errlen) {
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return code;
}

/**
 * refs_mkfs_sector_check() - is a sector size one mkfs accepts (FR-002)
 * @sector: the size
 * @err: receives the reason
 * @errlen: its size
 *
 * Return: 0 or REFS_MKFS_EXIT_REFUSED, with the number in the message.
 */
int refs_mkfs_sector_check(u32 sector, char *err, size_t errlen)
{
	if (sector == 512 || sector == 4096)
		return 0;
	return msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
		   "the sector size is %u; only 512 and 4096 are supported",
		   sector);
}

/**
 * refs_mkfs_size_check() - the size rules (FR-005, FR-006)
 * @bytes: the target's size
 * @min_containers: the minimum in containers, 0 for REFS_MKFS_MIN_CONT
 * @containers: receives the whole 64 MiB containers in @bytes
 * @err: receives the reason
 * @errlen: its size
 *
 * Return: 0 or REFS_MKFS_EXIT_REFUSED naming the minimum in MiB.
 */
int refs_mkfs_size_check(u64 bytes, u32 min_containers, u64 *containers,
			 char *err, size_t errlen)
{
	u64 n = bytes / REFS_MKFS_CONT_BYTES;
	u32 min = min_containers ? min_containers : REFS_MKFS_MIN_CONT;

	if (containers)
		*containers = n;
	if (n >= min)
		return 0;
	return msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
		   "the target holds %llu whole 64 MiB containers (%llu MiB); the minimum is %u containers (%llu MiB)",
		   (unsigned long long)n,
		   (unsigned long long)(n * (REFS_MKFS_CONT_BYTES >> 20)), min,
		   (unsigned long long)min * (REFS_MKFS_CONT_BYTES >> 20));
}

/* pread() until @len bytes or the end: the bytes read, or -errno */
static ssize_t pread_full(int fd, u8 *buf, size_t len, off_t off)
{
	size_t done = 0;

	while (done < len) {
		ssize_t n = pread(fd, buf + done, len - done, off + (off_t)done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (!n)
			break;
		done += n;
	}
	return (ssize_t)done;
}

static int probe(const char *path, u64 bytes, enum refs_mkfs_sig *sig)
{
	u8 *buf = calloc(1, REFS_MKFS_PROBE_LEN);
	u8 *tail = calloc(1, REFS_MKFS_PROBE_ZERO);
	size_t want = bytes < REFS_MKFS_PROBE_LEN ? (size_t)bytes :
			REFS_MKFS_PROBE_LEN;
	size_t tl = bytes < REFS_MKFS_PROBE_ZERO ? (size_t)bytes :
		    REFS_MKFS_PROBE_ZERO;
	ssize_t n;
	int fd, ret = 0;

	if (!buf || !tail) {
		free(buf);
		free(tail);
		return -ENOMEM;
	}
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ret = -errno;
		goto out;
	}
	/* full reads only: a short read would hide what lies behind it */
	n = pread_full(fd, buf, want, 0);
	if (n < 0)
		ret = (int)n;
	else if ((size_t)n != want)
		ret = -EIO;
	if (!ret && tl) {
		n = pread_full(fd, tail, tl, (off_t)(bytes - tl));
		if (n < 0)
			ret = (int)n;
		else if ((size_t)n != tl)
			ret = -EIO;
	}
	close(fd);
	if (!ret)
		*sig = refs_mkfs_sig_probe(buf, REFS_MKFS_PROBE_LEN, tl ? tail : NULL,
					   tl);
out:
	free(buf);
	free(tail);
	return ret;
}

/**
 * refs_mkfs_dev_check() - every check of the target, before any write
 * @o: the options
 * @env: where mountinfo and sysfs are; NULL fields take the system's
 * @t: receives the target
 * @err: receives the reason
 * @errlen: its size
 *
 * Order: type, size, sector size, mounted or held, signature, size rules.
 * Nothing is written and no file is created or grown.
 *
 * Return: 0, REFS_MKFS_EXIT_REFUSED, REFS_MKFS_EXIT_USAGE for a path that
 * is no usable target or an option that does not fit it, or
 * REFS_MKFS_EXIT_IO.
 */
int refs_mkfs_dev_check(const struct refs_mkfs_opts *o,
			const struct refs_mkfs_env *env,
			struct refs_mkfs_target *t, char *err, size_t errlen)
{
	struct refs_mkfs_env def = {
		.mountinfo = "/proc/self/mountinfo",
		.sys_dev_block = "/sys/dev/block",
		.sys_block = "/sys/block",
	};
	char why[256];
	struct stat st;
	char *mtab;
	int fd, ret;
	u64 fsize = 0;

	if (env) {
		if (env->mountinfo)
			def.mountinfo = env->mountinfo;
		if (env->sys_dev_block)
			def.sys_dev_block = env->sys_dev_block;
		if (env->sys_block)
			def.sys_block = env->sys_block;
	}
	env = &def;
	memset(t, 0, sizeof(*t));
	t->path = o->target;
	if (!o->target)
		return msg(err, errlen, REFS_MKFS_EXIT_USAGE, "no TARGET given");
	/* 1. the type; a symlink is followed */
	if (stat(o->target, &st) < 0) {
		if (errno != ENOENT)
			return msg(err, errlen, REFS_MKFS_EXIT_IO, "%s: %s",
				   o->target, strerror(errno));
		if (!o->have_size)
			return msg(err, errlen, REFS_MKFS_EXIT_USAGE,
				   "%s does not exist (--size creates an image file)",
				   o->target);
		t->bytes = o->size;
		t->grow = true;
		t->sector_size = o->sector_size ? o->sector_size : 512;
		goto rules;
	}
	t->exists = true;
	t->rdev = st.st_rdev;
	t->st_dev = st.st_dev;
	t->ino = st.st_ino;
	if (S_ISDIR(st.st_mode))
		return msg(err, errlen, REFS_MKFS_EXIT_USAGE,
			   "%s is a directory", o->target);
	t->is_blk = S_ISBLK(st.st_mode);
	if (!t->is_blk && !S_ISREG(st.st_mode))
		return msg(err, errlen, REFS_MKFS_EXIT_USAGE,
			   "%s is neither a block device nor a regular file",
			   o->target);
	/* 2. the size */
	if (t->is_blk) {
		if (o->have_size)
			return msg(err, errlen, REFS_MKFS_EXIT_USAGE,
				   "--size applies to image files, not to a block device");
		if (o->sector_size)
			return msg(err, errlen, REFS_MKFS_EXIT_USAGE,
				   "--sector-size applies to image files; the device decides");
		fd = open(o->target, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
		if (fd < 0)
			return msg(err, errlen, REFS_MKFS_EXIT_IO, "%s: %s",
				   o->target, strerror(errno));
		if (ioctl(fd, BLKGETSIZE64, &fsize) < 0) {
			ret = msg(err, errlen, REFS_MKFS_EXIT_IO,
				  "%s: cannot read the size: %s", o->target,
				  strerror(errno));
			close(fd);
			return ret;
		}
		/* 3. the sector size */
		{
			int ss = 0;

			if (ioctl(fd, BLKSSZGET, &ss) < 0)
				ss = 0;
			t->sector_size = ss;
		}
		close(fd);
	} else {
		fsize = st.st_size;
		t->sector_size = o->sector_size ? o->sector_size : 512;
		if (o->have_size && o->size < fsize)
			return msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
				   "--size %llu is smaller than the file (%llu bytes); it would cut off data",
				   (unsigned long long)o->size,
				   (unsigned long long)fsize);
	}
	t->bytes = o->have_size && o->size > fsize ? o->size : fsize;
	t->grow = t->bytes > fsize;
	t->checked_size = fsize;
rules:
	ret = refs_mkfs_sector_check(t->sector_size, err, errlen);
	if (ret)
		return ret;
	/* 4. mounted or held */
	if (t->exists) {
		mtab = read_text(env->mountinfo, MTAB_MAX);
		/*
		 * an unreadable or oversized mount table is no proof that
		 * nothing is mounted
		 */
		if (!mtab)
			return msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
				   "cannot read the whole mount table %s (unreadable or above %u MiB); cannot tell whether %s is in use",
				   env->mountinfo, MTAB_MAX >> 20, o->target);
		if (t->is_blk) {
			if (dev_busy(env, mtab, major(st.st_rdev),
				     minor(st.st_rdev), why, sizeof(why))) {
				free(mtab);
				return msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
					   "%s is in use: %s", o->target, why);
			}
		} else if (file_busy(env, mtab, &st, why, sizeof(why))) {
			free(mtab);
			return msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
				   "%s is in use: %s", o->target, why);
		}
		free(mtab);
		/* 5. the signature probe */
		ret = probe(o->target, fsize, &t->sig);
		if (ret)
			return msg(err, errlen, REFS_MKFS_EXIT_IO, "%s: %s",
				   o->target, strerror(-ret));
		if (t->sig != REFS_MKFS_SIG_NONE && !o->force)
			return msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
				   "%s holds %s; use -f to overwrite it",
				   o->target, refs_mkfs_sig_name(t->sig));
	}
	/* 6. the size rules */
	return refs_mkfs_size_check(t->bytes, o->min_containers, &t->containers,
				    err, errlen);
}

/**
 * refs_mkfs_dev_grow() - create or extend an image file (--size)
 * @t: a target that passed refs_mkfs_dev_check()
 * @err: receives the reason
 * @errlen: its size
 *
 * Sparse, by ftruncate(). Called by refs_mkfs_dev_open() once the file is
 * open and locked, after every other check passed.
 *
 * Return: 0 or REFS_MKFS_EXIT_IO.
 */
int refs_mkfs_dev_grow(const struct refs_mkfs_target *t, char *err,
		       size_t errlen)
{
	int fd;

	if (!t->grow)
		return 0;
	if (t->is_blk)
		return msg(err, errlen, REFS_MKFS_EXIT_IO,
			   "internal error: grow on a block device");
	fd = open(t->path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
	if (fd < 0)
		return msg(err, errlen, REFS_MKFS_EXIT_IO, "%s: %s", t->path,
			   strerror(errno));
	if (ftruncate(fd, t->bytes) < 0) {
		int e = errno;

		close(fd);
		return msg(err, errlen, REFS_MKFS_EXIT_IO,
			   "%s: cannot set the size: %s", t->path, strerror(e));
	}
	close(fd);
	return 0;
}

/**
 * refs_mkfs_dev_open() - open the target for writing, after the checks
 * @t: the target
 * @dev: receives the device
 * @err: receives the reason
 * @errlen: its size
 *
 * Return: 0, REFS_MKFS_EXIT_REFUSED when it is busy (another opener, a
 * mount), REFS_MKFS_EXIT_IO otherwise.
 */
int refs_mkfs_dev_open(const struct refs_mkfs_target *t, struct refs_dev **dev,
		       char *err, size_t errlen)
{
	int flags = O_RDWR | O_CLOEXEC | O_NONBLOCK, fd, ret;
	struct flock ofd = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
	struct stat st;
	u64 size;

	*dev = NULL;
	/* a new image file starts empty; it is locked before it is grown */
	if (t->grow && !t->exists) {
		fd = open(t->path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
		if (fd < 0)
			return msg(err, errlen, REFS_MKFS_EXIT_IO, "%s: %s",
				   t->path, strerror(errno));
		close(fd);
	}
	if (t->is_blk)
		flags |= O_EXCL;
	fd = open(t->path, flags);
	if (fd < 0)
		return msg(err, errlen,
			   errno == EBUSY ? REFS_MKFS_EXIT_REFUSED : REFS_MKFS_EXIT_IO,
			   "%s: %s", t->path, strerror(errno));
	/*
	 * the target opened must be the one checked: the same device number,
	 * or the same file (device and inode), of the size the checks saw
	 */
	if (fstat(fd, &st) < 0) {
		ret = msg(err, errlen, REFS_MKFS_EXIT_IO, "%s: %s", t->path,
			  strerror(errno));
		goto fail;
	}
	if (t->is_blk) {
		if (!S_ISBLK(st.st_mode) || st.st_rdev != t->rdev ||
		    ioctl(fd, BLKGETSIZE64, &size) < 0 || size != t->checked_size) {
			ret = msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
				  "%s changed between the checks and the open; nothing was written",
				  t->path);
			goto fail;
		}
	} else {
		if (!S_ISREG(st.st_mode) ||
		    (t->exists && (st.st_dev != t->st_dev || st.st_ino != t->ino ||
				   (u64)st.st_size != t->checked_size)) ||
		    (!t->exists && st.st_size)) {
			ret = msg(err, errlen, REFS_MKFS_EXIT_REFUSED,
				  "%s changed between the checks and the open; nothing was written",
				  t->path);
			goto fail;
		}
		/* busy: another flock holder, or another open file description's lock */
		if (flock(fd, LOCK_EX | LOCK_NB) < 0 ||
		    fcntl(fd, F_OFD_SETLK, &ofd) < 0) {
			ret = msg(err, errlen,
				  errno == EWOULDBLOCK || errno == EAGAIN ||
				  errno == EACCES ? REFS_MKFS_EXIT_REFUSED :
				  REFS_MKFS_EXIT_IO,
				  "%s is in use by another process (locked)",
				  t->path);
			goto fail;
		}
	}
	ret = refs_filedev_rw_from_fd(fd, dev);
	if (ret)
		return msg(err, errlen, REFS_MKFS_EXIT_IO, "%s: %s", t->path,
			   strerror(-ret));
	if (t->grow) {
		ret = refs_mkfs_dev_grow(t, err, errlen);
		if (ret) {
			refs_dev_put(*dev);
			*dev = NULL;
			return ret;
		}
		(*dev)->size = t->bytes;
	}
	return 0;
fail:
	close(fd);
	return ret;
}
