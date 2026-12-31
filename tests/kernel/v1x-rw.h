/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * v1x-rw.h: writing to a ReFS 1.1 or 1.2 volume (spec 057 T083), the same
 * steps on both drivers: the init runs them on the driver (serials rwv1x
 * and rwv1full), refs-fuse-rw-test.sh on refs-fuse, with
 * -x c -DV1X_RW_MAIN: steps|full FOLDER driver|model.
 *
 * "model" runs the steps in a folder of an ordinary file system, without
 * those that must be refused: the tree they leave there is what refs-extract
 * must find on the volume (v1x-check.sh). The steps check what they can
 * read back themselves as well.
 */
#ifndef V1X_RW_H
#define V1X_RW_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

/* enough for tables of several pages (spec 057 FR-018); none is refused */
#define V1X_EXTENTS	100	/* runs of clusters per file */
#define V1X_NAMES	2000	/* files in one folder */
#define V1X_NAMES_KEEP	300	/* those the step leaves */

#define V1X_CLUSTER	65536

static char v1_top[PATH_MAX], v1_why[192];
static bool v1_model;
static void (*v1_drop)(void);

static const char *v1_path(const char *name)
{
	static char buf[4][PATH_MAX + 128];
	static int k;

	k = (k + 1) % 4;
	snprintf(buf[k], sizeof(buf[k]), "%s/v1/%s", v1_top, name);
	return buf[k];
}

/* the first thing that went wrong in a step is kept */
static bool v1_fail(const char *what, const char *name, int err)
{
	if (!v1_why[0])
		snprintf(v1_why, sizeof(v1_why), "%s %s: %s", what, name,
			 err ? strerror(err) : "succeeded or other content");
	return false;
}

static bool v1_do(const char *what, const char *name, long ret)
{
	return ret >= 0 || v1_fail(what, name, errno);
}

/* @ret must be a refusal with @err */
static bool v1_refused(const char *what, const char *name, long ret, int err)
{
	int got = ret < 0 ? errno : 0;

	v1_why[0] = 0;		/* what @ret's own check may have left */
	return got == err || v1_fail(what, name, got);
}

/* the byte at @off of a file written with @seed; seed 0: zeros */
static unsigned char v1_byte(size_t off, unsigned int seed)
{
	return seed ? off * seed + (off >> 12) + 3 : 0;
}

static bool v1_fdput(int fd, const char *name, size_t off, size_t len,
		     unsigned int seed)
{
	/* in one call: each call may take a run of clusters of its own */
	static unsigned char buf[16 * V1X_CLUSTER];
	size_t n, i;
	ssize_t got;

	for (; len; off += n, len -= n) {
		n = len < sizeof(buf) ? len : sizeof(buf);
		for (i = 0; i < n; i++)
			buf[i] = v1_byte(off + i, seed);
		got = pwrite(fd, buf, n, off);
		if (got != (ssize_t)n)
			return v1_fail("write", name, got < 0 ? errno : EIO);
	}
	return true;
}

/* @len bytes of @seed at @off of @name, opened with @flags as well */
static bool v1_put(const char *name, int flags, size_t off, size_t len,
		   unsigned int seed)
{
	int fd = open(v1_path(name), O_WRONLY | flags, 0644);
	bool ok;

	if (fd < 0)
		return v1_fail("open for writing", name, errno);
	ok = v1_fdput(fd, name, off, len, seed);
	return (!close(fd) || v1_fail("close", name, errno)) && ok;
}

static bool v1_new(const char *name, size_t len, unsigned int seed)
{
	return v1_put(name, O_CREAT | O_EXCL, 0, len, seed);
}

static bool v1_is(const char *name, size_t off, size_t len, unsigned int seed)
{
	static unsigned char buf[V1X_CLUSTER];
	int fd = open(v1_path(name), O_RDONLY);
	size_t n, i;

	if (fd < 0)
		return v1_fail("open", name, errno);
	for (; len; off += n, len -= n) {
		n = len < sizeof(buf) ? len : sizeof(buf);
		if (pread(fd, buf, n, off) != (ssize_t)n)
			break;
		for (i = 0; i < n && buf[i] == v1_byte(off + i, seed); i++)
			;
		if (i < n)
			break;
	}
	close(fd);
	return !len || v1_fail("content of", name, 0);
}

static bool v1_size(const char *name, off_t size)
{
	struct stat st;

	if (stat(v1_path(name), &st))
		return v1_fail("stat", name, errno);
	return st.st_size == size || v1_fail("size of", name, 0);
}

static bool v1_gone(const char *name)
{
	struct stat st;

	return v1_refused("stat of the gone", name, stat(v1_path(name), &st),
			  ENOENT);
}

static bool v1_mkdir(const char *name)
{
	return v1_do("mkdir", name, mkdir(v1_path(name), 0755));
}

static bool v1_mv(const char *from, const char *to)
{
	return v1_do("rename", from, rename(v1_path(from), v1_path(to)));
}

static bool v1_rm(const char *name)
{
	return v1_do("unlink", name, unlink(v1_path(name)));
}

static bool v1_cut(const char *name, off_t size)
{
	return v1_do("truncate", name, truncate(v1_path(name), size));
}

/* FUSE passes no syncfs(2) on, an fsync of a folder commits as well */
static bool v1_sync(void)
{
	int fd = open(v1_path(""), O_RDONLY | O_DIRECTORY);
	bool ok = v1_do("syncfs", "", fd < 0 ? -1 : syncfs(fd)) &&
		  v1_do("fsync", "the folder", fsync(fd));

	if (fd >= 0)
		close(fd);
	return ok;
}

/* everything written, and what is cached dropped */
static bool v1_cold(void)
{
	bool ok = v1_sync();

	if (v1_drop)
		v1_drop();
	return ok;
}

static unsigned long long v1_ino(const char *name)
{
	struct stat st;

	return stat(v1_path(name), &st) ? 0 : st.st_ino;
}

/* the names of folder @name but for . and .. */
static int v1_count(const char *name)
{
	DIR *dir = opendir(v1_path(name));
	struct dirent *de;
	int n = 0;

	while (dir && (de = readdir(dir)))
		n += strcmp(de->d_name, ".") && strcmp(de->d_name, "..");
	if (dir)
		closedir(dir);
	return dir ? n : -1;
}

/* the clusters statfs says data can take */
static long long v1_avail(void)
{
	struct statfs sf;

	if (statfs(v1_top, &sf))
		return -1;
	return (long long)sf.f_bavail * sf.f_bsize / V1X_CLUSTER;
}

/* just below three clusters */
#define V1X_APPENDS	39

static bool v1_append(void)
{
	size_t off = 0;
	int i, fd;

	for (i = 0; i < V1X_APPENDS; i++, off += 4999) {
		fd = open(v1_path("append"), O_WRONLY | O_CREAT | O_APPEND, 0644);
		if (fd < 0)
			return v1_fail("open", "append", errno);
		/* O_APPEND decides where; @off is only the pattern's */
		if (!v1_fdput(fd, "append", off, 4999, 5) || close(fd))
			return v1_fail("append", "append", errno);
	}
	return v1_size("append", off) && v1_is("append", 0, off, 5);
}

static bool v1_times(const char *name, long sec)
{
	/* what ReFS keeps: units of 100 ns */
	struct timespec ts[2] = { { sec + 7, 700 }, { sec, 123456700 } };
	struct stat st;

	if (utimensat(AT_FDCWD, v1_path(name), ts, 0))
		return v1_fail("utimensat", name, errno);
	if (!v1_cold() || stat(v1_path(name), &st))
		return v1_fail("stat", name, errno);
	return (st.st_mtim.tv_sec == sec && st.st_mtim.tv_nsec == 123456700 &&
		st.st_atim.tv_sec == sec + 7 && st.st_atim.tv_nsec == 700) ||
	       v1_fail("times of", name, 0);
}

static bool v1_attrs(void)
{
	unsigned char at[4] = { 0x22 }, got[4] = "";	/* hidden, archive */
	static const unsigned char b19[4] = { 0x20, 0, 0x08, 0 };
	static const unsigned char b20[4] = { 0x20, 0, 0x10, 0 };
	const char *x = "system.ntfs_attrib", *p;
	struct stat st;

	if (!v1_new("attr", 100, 7) ||
	    !v1_do("chmod", "attr", chmod(v1_path("attr"), 0444)) ||
	    stat(v1_path("attr"), &st) || st.st_mode & 0222)
		return v1_fail("read-only mode of", "attr", 0);
	if (v1_model)
		return v1_do("chmod", "attr", chmod(v1_path("attr"), 0644));
	if (!v1_refused("unlink of the read-only", "attr",
			unlink(v1_path("attr")), EPERM) ||
	    !v1_do("chmod", "attr", chmod(v1_path("attr"), 0644)))
		return false;
	p = v1_path("attr");
	if (setxattr(p, x, at, 4, 0) || !v1_cold() ||
	    getxattr(p, x, got, 4) != 4)
		return v1_fail("setxattr", x, errno);
	if (memcmp(at, got, 4))
		return v1_fail("value of", x, 0);
	/* FR-043 */
	return v1_refused("attribute 0x80000", "attr", setxattr(p, x, b19, 4, 0),
			  EINVAL) &&
	       v1_refused("attribute 0x100000", "attr",
			  setxattr(p, x, b20, 4, 0), EINVAL) &&
	       ((getxattr(p, x, got, 4) == 4 && !memcmp(at, got, 4)) ||
		v1_fail("value after a refusal of", x, 0));
}

/* what 1.x does not have, or no fact states (FR-033, FR-044) */
static bool v1_no(void)
{
	if (v1_model)
		return true;
	return v1_refused("link", "attr", link(v1_path("attr"), v1_path("ln")),
			  EPERM) &&
	       v1_refused("symlink", "sl", symlink("attr", v1_path("sl")),
			  EOPNOTSUPP) &&
	       v1_refused("mkfifo", "ff", mkfifo(v1_path("ff"), 0644),
			  EOPNOTSUPP) &&
	       v1_gone("ln") && v1_gone("sl") && v1_gone("ff");
}

static bool v1_unlinked(void)
{
	unsigned char c[2];
	bool ok;
	int fd;

	if (!v1_new("open-gone", 70000, 11))
		return false;
	fd = open(v1_path("open-gone"), O_RDWR);
	if (fd < 0)
		return v1_fail("open", "open-gone", errno);
	ok = v1_rm("open-gone") && v1_gone("open-gone") && v1_sync() &&
	     v1_fdput(fd, "open-gone", 69999, 2, 13);
	ok = ok && ((pread(fd, c, 2, 69998) == 2 && c[0] == v1_byte(69998, 11) &&
		     c[1] == v1_byte(69999, 13)) ||
		    v1_fail("read of the unlinked", "open-gone", 0));
	close(fd);
	return ok && v1_gone("open-gone") && v1_new("open-gone", 10, 17) &&
	       v1_is("open-gone", 0, 10, 17);
}

static bool v1_open_target(void)
{
	bool ok;
	int fd;

	if (!v1_new("ot-new", 300, 19) || !v1_new("ot-old", 400, 23))
		return false;
	fd = open(v1_path("ot-old"), O_RDONLY);
	if (fd < 0)
		return v1_fail("open", "ot-old", errno);
	/* a replace of an open file (owner 2026-12-06) */
	ok = v1_model || (v1_refused("rename over the open", "ot-old",
				     rename(v1_path("ot-new"), v1_path("ot-old")),
				     EBUSY) &&
			  v1_is("ot-new", 0, 300, 19) &&
			  v1_is("ot-old", 0, 400, 23));
	close(fd);
	return ok && v1_mv("ot-new", "ot-old") && v1_gone("ot-new") &&
	       v1_size("ot-old", 300) && v1_is("ot-old", 0, 300, 19);
}

/* Clusters to two files in turn: each cluster is a new run of its file */
static bool v1_extents(void)
{
	int i, k, fd[2];
	const char *name[2] = { "run-a", "run-b" };
	bool ok = true;

	for (k = 0; k < 2; k++) {
		if (!v1_new(name[k], 0, 1))
			return false;
		fd[k] = open(v1_path(name[k]), O_WRONLY);
		if (fd[k] < 0)
			return v1_fail("open", name[k], errno);
	}
	for (i = 0; ok && i < V1X_EXTENTS; i++)
		for (k = 0; ok && k < 2; k++)
			/* a kernel may only find out when it writes back */
			ok = v1_fdput(fd[k], name[k], (size_t)i * V1X_CLUSTER,
				      V1X_CLUSTER, 29 + k) &&
			     v1_do("fsync", name[k], fsync(fd[k]));
	for (k = 0; k < 2; k++) {
		close(fd[k]);
		/* and a file with so many runs can be changed */
		ok = ok && v1_cold() &&
		     v1_is(name[k], 0, (size_t)V1X_EXTENTS * V1X_CLUSTER, 29 + k) &&
		     v1_put(name[k], 0, 100, 1000, 31);
	}
	return ok;
}

static bool v1_names(void)
{
	char name[32];
	int i, fd;

	if (!v1_mkdir("names"))
		return false;
	for (i = 0; i < (v1_model ? V1X_NAMES_KEEP : V1X_NAMES); i++) {
		snprintf(name, sizeof(name), "names/file%04d", i);
		fd = open(v1_path(name), O_CREAT | O_EXCL | O_WRONLY, 0644);
		if (fd < 0)
			return v1_fail("create", name, errno);
		close(fd);
	}
	if (v1_model)
		return true;
	if (!v1_cold() || v1_count("names") != V1X_NAMES)
		return v1_fail("listing of", "names", 0);
	for (i = V1X_NAMES_KEEP; i < V1X_NAMES; i++) {
		snprintf(name, sizeof(name), "names/file%04d", i);
		if (!v1_rm(name))
			return false;
	}
	return (v1_cold() && v1_count("names") == V1X_NAMES_KEEP) ||
	       v1_fail("listing after the deletes of", "names", 0);
}

static bool v1_mmap(void)
{
	unsigned char *p;
	size_t i;
	int fd;

	if (!v1_new("mapped", 5 * 4096 + 100, 37))
		return false;
	fd = open(v1_path("mapped"), O_RDWR);
	p = fd < 0 ? MAP_FAILED : mmap(NULL, 6 * 4096, PROT_READ | PROT_WRITE,
				       MAP_SHARED, fd, 0);
	if (fd >= 0)
		close(fd);
	if (p == MAP_FAILED)
		return v1_fail("mmap", "mapped", errno);
	/* over a page border and up to the end of the file */
	for (i = 4000; i < 9000; i++)
		p[i] = v1_byte(i, 41);
	for (i = 5 * 4096; i < 5 * 4096 + 100; i++)
		p[i] = v1_byte(i, 43);
	if (msync(p, 6 * 4096, MS_SYNC))
		return v1_fail("msync", "mapped", errno);
	p[12288] = 0x77;	/* only the unmap and the unmount write it */
	munmap(p, 6 * 4096);
	return v1_cold() && v1_is("mapped", 0, 4000, 37) &&
	       v1_is("mapped", 4000, 5000, 41) &&
	       v1_is("mapped", 9000, 12288 - 9000, 37) &&
	       v1_is("mapped", 5 * 4096, 100, 43) &&
	       v1_size("mapped", 5 * 4096 + 100);
}

static bool v1_syncs(void)
{
	int fd = open(v1_path("synced"), O_CREAT | O_EXCL | O_RDWR | O_DSYNC,
		      0644);
	bool ok;

	if (fd < 0)
		return v1_fail("open", "synced", errno);
	ok = v1_fdput(fd, "synced", 0, 70000, 47) &&
	     v1_do("fdatasync", "synced", fdatasync(fd)) &&
	     v1_do("ftruncate", "synced", ftruncate(fd, 66000)) &&
	     v1_do("fsync", "synced", fsync(fd)) &&
	     v1_do("fsync again", "synced", fsync(fd));
	close(fd);
	fd = open(v1_path(""), O_RDONLY | O_DIRECTORY);
	ok = ok && v1_do("fsync of", "the folder", fd < 0 ? -1 : fsync(fd));
	if (fd >= 0)
		close(fd);
	return ok && v1_is("synced", 0, 66000, 47);
}

/* data takes clusters and gives them back */
static bool v1_space(void)
{
	long long a, b, c;

	if (v1_model)
		return true;
	if (!v1_sync())
		return false;
	a = v1_avail();
	if (!v1_new("space", 10 * V1X_CLUSTER, 53))
		return false;
	b = v1_avail();
	if (!v1_rm("space") || !v1_sync())
		return false;
	c = v1_avail();
	/* the tables' own pages move: a few clusters either way */
	if (a - b >= 10 && a - b <= 16 && c >= a - 6 && c <= a + 6)
		return true;
	snprintf(v1_why, sizeof(v1_why), "free: %lld, with 10 clusters %lld, without %lld",
		 a, b, c);
	return false;
}

/*
 * Random changes of small files in three folders, each file kept in memory
 * as it must be. Three clusters at most, so no file passes the run limit.
 */
#define V1R_FILES	24
#define V1R_MAX		(3 * V1X_CLUSTER)

static struct {
	bool there;
	unsigned int size;
	unsigned char data[V1R_MAX];
} v1_files[V1R_FILES];

static unsigned int v1_seed;

static unsigned int v1_rand(void)
{
	v1_seed ^= v1_seed << 13;
	v1_seed ^= v1_seed >> 17;
	v1_seed ^= v1_seed << 5;
	return v1_seed;
}

static const char *v1r_name(int i)
{
	static char buf[4][16];
	static int k;

	k = (k + 1) % 4;
	snprintf(buf[k], sizeof(buf[k]), "r%d/f%02d", i % 3, i);
	return buf[k];
}

static bool v1r_is(int i)
{
	static unsigned char buf[V1R_MAX + 1];
	const char *name = v1r_name(i);
	ssize_t n;
	int fd;

	if (!v1_files[i].there)
		return v1_gone(name);
	fd = open(v1_path(name), O_RDONLY);
	if (fd < 0)
		return v1_fail("open", name, errno);
	n = pread(fd, buf, sizeof(buf), 0);
	close(fd);
	return (n == (ssize_t)v1_files[i].size &&
		!memcmp(buf, v1_files[i].data, n)) ||
	       v1_fail("content of", name, 0);
}

static bool v1r_write(int i, int flags, unsigned int off, unsigned int len)
{
	int fd = open(v1_path(v1r_name(i)), O_WRONLY | O_CREAT | flags, 0644);
	unsigned int k, seed = v1_rand();
	ssize_t n;

	if (fd < 0)
		return v1_fail("open for writing", v1r_name(i), errno);
	if (!v1_files[i].there || flags & O_TRUNC)
		v1_files[i].size = 0;
	v1_files[i].there = true;
	if (len && off > v1_files[i].size)
		memset(v1_files[i].data + v1_files[i].size, 0,
		       off - v1_files[i].size);
	for (k = 0; k < len; k++)
		v1_files[i].data[off + k] = v1_byte(k, seed | 1);
	n = pwrite(fd, v1_files[i].data + off, len, off);
	if (len && off + len > v1_files[i].size)
		v1_files[i].size = off + len;
	return ((!close(fd) && n == (ssize_t)len) ||
		v1_fail("write", v1r_name(i), errno));
}

static bool v1_random(int ops)
{
	unsigned int a, b;
	bool ok = true;
	int i, j, op;

	/* the same on every volume, also the next one of this process */
	v1_seed = 20260718;
	memset(v1_files, 0, sizeof(v1_files));
	for (op = 0; op < 3; op++)
		if (!v1_mkdir(op ? op > 1 ? "r2" : "r1" : "r0"))
			return false;
	for (op = 0; ok && op < ops; op++) {
		i = v1_rand() % V1R_FILES;
		j = v1_rand() % V1R_FILES;
		a = v1_rand() % V1R_MAX;
		b = v1_rand() % (V1R_MAX - a);
		switch (v1_rand() % 8) {
		case 0:
			ok = v1r_write(i, O_TRUNC, 0, a);
			break;
		case 1:
		case 2:
			ok = v1r_write(i, 0, a, b);
			break;
		case 3:		/* a few bytes, maybe over the end */
			ok = v1r_write(i, 0, a, b % 100);
			break;
		case 4:
			if (!v1_files[i].there)
				break;
			ok = v1_cut(v1r_name(i), a);
			if (a > v1_files[i].size)
				memset(v1_files[i].data + v1_files[i].size, 0,
				       a - v1_files[i].size);
			v1_files[i].size = a;
			break;
		case 5:
			if (!v1_files[i].there)
				break;
			ok = v1_rm(v1r_name(i));
			v1_files[i].there = false;
			break;
		case 6:		/* also over another, and to another folder */
			if (!v1_files[i].there || i == j)
				break;
			ok = v1_mv(v1r_name(i), v1r_name(j));
			v1_files[j] = v1_files[i];
			v1_files[i].there = false;
			break;
		default:
			ok = v1r_is(i);
		}
		if (op % 64 == 63)
			ok = ok && v1_cold();
		if (!ok) {
			char why[sizeof(v1_why)];

			memcpy(why, v1_why, sizeof(why));
			snprintf(v1_why, sizeof(v1_why), "operation %d: %.150s",
				 op, why);
		}
	}
	for (i = 0; ok && i < V1R_FILES; i++)
		ok = v1r_is(i);
	return ok;
}

/*
 * New names with the lower-case member of a pair that 1.x and 3.x map each to
 * another one: refused on 1.2, by every way to make a name; the upper-case
 * one, and both on 1.1, are ordinary names, and each finds the other (FR-034;
 * all pairs: userspace/tests/refs_w1x_steps_test.c). Leaves nothing.
 */
static bool v1_pairs(void)
{
	static const char *const pair[][2] = {
		{ "\xC3\xBF", "\xC5\xB8" },	/* U+00FF, U+0178 */
		{ "\xC6\xBF", "\xC7\xB7" },	/* U+01BF, U+01F7 */
		{ "\xE1\xBC\x80", "\xE1\xBC\x88" },	/* U+1F00, U+1F08 */
		{ "\xE1\xBE\xB3", "\xE1\xBE\xBC" },	/* U+1FB3, U+1FBC */
	};
	const int make = O_CREAT | O_EXCL | O_WRONLY;
	char lo[32], hi[32];
	unsigned int i;
	bool v12;

	if (v1_model)
		return true;
	if (!v1_mkdir("pairs") || !v1_new("pairs/plain", 100, 3))
		return false;
	/* 1.1 has no named streams */
	v12 = !setxattr(v1_path("pairs/plain"), "user.v12", "1", 1, 0);
	if (!v12 && errno != EOPNOTSUPP)
		return v1_fail("setxattr", "pairs/plain", errno);
	for (i = 0; i < sizeof(pair) / sizeof(pair[0]); i++) {
		snprintf(lo, sizeof(lo), "pairs/a%s", pair[i][0]);
		snprintf(hi, sizeof(hi), "pairs/A%s", pair[i][1]);
		if (v12 &&
		    (!v1_refused("create", lo, open(v1_path(lo), make, 0644),
				 EINVAL) ||
		     !v1_refused("mkdir", lo, mkdir(v1_path(lo), 0755), EINVAL) ||
		     !v1_refused("rename to", lo,
				 rename(v1_path("pairs/plain"), v1_path(lo)),
				 EINVAL) ||
		     !v1_cold() || !v1_gone(lo)))
			return false;
		if (!v1_new(v12 ? hi : lo, 100, 5) || !v1_cold() ||
		    !v1_is(v12 ? lo : hi, 0, 100, 5) || v1_ino(lo) != v1_ino(hi))
			return v1_fail("the other member of", hi, 0);
		if (!v1_refused("create again", v12 ? hi : lo,
				open(v1_path(v12 ? hi : lo), make, 0644), EEXIST) ||
		    (!v12 && !v1_mv(lo, hi)) || !v1_cold() ||
		    v1_count("pairs") != 2 || !v1_rm(hi) || !v1_gone(hi))
			return v1_fail("names of the pair", hi, 0);
	}
	return v1_rm("pairs/plain") &&
	       v1_do("rmdir", "pairs", rmdir(v1_path("pairs")));
}

/*
 * The steps, each reported through @res; @model: a folder of another file
 * system; @drop: forgets what the kernel cached, or NULL
 */
static void v1x_steps(const char *mnt, bool model, void (*drop)(void),
		      void (*res)(const char *step, bool ok, const char *why))
{
	unsigned long long ino = 0;

#define V1(step, cond) \
	(v1_why[0] = 0, res(step, cond, v1_why))
	snprintf(v1_top, sizeof(v1_top), "%s", mnt);
	v1_model = model;
	v1_drop = drop;
	V1("folder", v1_mkdir(""));
	V1("create and write",
	   v1_new("empty", 0, 1) && v1_new("small", 10000, 3) &&
	   v1_new("large", 200000, 5) && v1_size("empty", 0) &&
	   v1_is("small", 0, 10000, 3) && v1_is("large", 0, 200000, 5) &&
	   v1_refused("create again", "small",
		      open(v1_path("small"), O_CREAT | O_EXCL | O_WRONLY, 0644),
		      EEXIST));
	V1("overwrite and extend",
	   v1_put("large", 0, 100000, 5000, 7) &&
	   v1_put("large", 0, 199000, 5000, 11) && v1_cold() &&
	   v1_size("large", 204000) && v1_is("large", 0, 100000, 5) &&
	   v1_is("large", 100000, 5000, 7) && v1_is("large", 105000, 94000, 5) &&
	   v1_is("large", 199000, 5000, 11));
	V1("append", v1_append());
	V1("truncate",
	   v1_new("cut", 150000, 13) && v1_cut("cut", 70001) && v1_cold() &&
	   v1_size("cut", 70001) && v1_is("cut", 0, 70001, 13) &&
	   v1_cut("cut", 140000) && v1_cold() && v1_is("cut", 0, 70001, 13) &&
	   v1_is("cut", 70001, 69999, 0) && v1_new("cut0", 66000, 17) &&
	   v1_cut("cut0", 0) && v1_size("cut0", 0) &&
	   v1_put("cut0", 0, 0, 100, 19) && v1_is("cut0", 0, 100, 19));
	V1("write past the end",
	   v1_new("gap", 100, 23) && v1_put("gap", 0, 90000, 100, 29) &&
	   v1_cold() && v1_size("gap", 90100) && v1_is("gap", 0, 100, 23) &&
	   v1_is("gap", 100, 89900, 0) && v1_is("gap", 90000, 100, 29));
	V1("times",
	   v1_new("t-file", 10, 3) && v1_times("t-file", 1000000000) &&
	   v1_mkdir("t-dir") && v1_times("t-dir", 1500000000) &&
	   v1_is("t-file", 0, 10, 3));
	V1("attributes", v1_attrs());
	V1("refused for this version", v1_no());
	V1("unlink",
	   v1_new("gone", 70000, 3) && v1_rm("gone") && v1_gone("gone") &&
	   v1_refused("unlink again", "gone", unlink(v1_path("gone")), ENOENT));
	V1("unlink of an open file", v1_unlinked());
	V1("rename",
	   v1_new("old", 5000, 3) && (ino = v1_ino("old")) &&
	   v1_mv("old", "new") && v1_gone("old") && v1_cold() &&
	   v1_is("new", 0, 5000, 3) &&
	   (v1_ino("new") == ino || v1_fail("inode number of", "new", 0)) &&
	   v1_refused("rename without replacing", "small",
		      syscall(SYS_renameat2, AT_FDCWD, v1_path("new"), AT_FDCWD,
			      v1_path("small"), 1 /* RENAME_NOREPLACE */),
		      EEXIST));
	V1("replace",
	   v1_new("rep1", 70000, 7) && v1_new("rep2", 9000, 11) &&
	   v1_mv("rep2", "rep1") && v1_gone("rep2") && v1_size("rep1", 9000) &&
	   v1_cold() && v1_is("rep1", 0, 9000, 11));
	V1("replace of an open file", v1_open_target());
	V1("folders",
	   v1_mkdir("d1") && v1_mkdir("d1/d2") && v1_mkdir("d1/d2/d3") &&
	   v1_refused("mkdir again", "d1", mkdir(v1_path("d1"), 0755), EEXIST) &&
	   v1_new("d1/d2/in", 100, 3) &&
	   v1_refused("rmdir of a full", "d1/d2", rmdir(v1_path("d1/d2")),
		      ENOTEMPTY) &&
	   v1_do("rmdir", "d1/d2/d3", rmdir(v1_path("d1/d2/d3"))) &&
	   v1_gone("d1/d2/d3") && v1_count("d1/d2") == 1);
	V1("file moved",
	   v1_mkdir("e1") && v1_new("mv", 80000, 13) && (ino = v1_ino("mv")) &&
	   v1_mv("mv", "e1/mv") && v1_gone("mv") && v1_cold() &&
	   v1_is("e1/mv", 0, 80000, 13) &&
	   (v1_ino("e1/mv") == ino || v1_fail("inode number of", "e1/mv", 0)) &&
	   v1_put("e1/mv", 0, 80000, 60000, 17) && v1_mv("e1/mv", "d1/mv2") &&
	   v1_mv("d1/mv2", "mv3") && v1_is("mv3", 0, 80000, 13) &&
	   v1_is("mv3", 80000, 60000, 17));
	V1("file moved over another",
	   v1_new("e1/over", 100, 3) && v1_new("over", 66000, 19) &&
	   v1_mv("over", "e1/over") && v1_gone("over") && v1_cold() &&
	   v1_size("e1/over", 66000) && v1_is("e1/over", 0, 66000, 19));
	V1("moved, then written",
	   v1_new("mw", 1000, 3) && v1_mv("mw", "e1/mw") &&
	   v1_put("e1/mw", 0, 1000, 70000, 5) && v1_cold() &&
	   v1_is("e1/mw", 0, 1000, 3) && v1_is("e1/mw", 1000, 70000, 5));
	V1("folder moved",
	   v1_mv("d1/d2", "e1/d2") && v1_gone("d1/d2") && v1_cold() &&
	   v1_is("e1/d2/in", 0, 100, 3) && v1_new("e1/d2/later", 50, 5) &&
	   v1_refused("a folder into itself", "e1",
		      rename(v1_path("e1"), v1_path("e1/d2/e1")), EINVAL) &&
	   v1_mv("e1/d2", "e1/d2 renamed") &&
	   v1_mv("e1/d2 renamed", "d2 renamed") && v1_mv("d2 renamed", "d4") &&
	   v1_is("d4/in", 0, 100, 3) && v1_is("d4/later", 0, 50, 5) &&
	   v1_do("rmdir", "d1", rmdir(v1_path("d1"))));
	V1("runs per file", v1_extents());
	V1("names per folder", v1_names());
	V1("names of the case pairs", v1_pairs());
	V1("mmap", v1_mmap());
	V1("fsync, fdatasync, O_DSYNC", v1_syncs());
	V1("free space", v1_space());
	V1("random changes against a model", v1_random(1500));
#undef V1
}

/*
 * A volume filled until statfs shows no cluster for data: what Windows holds
 * back stays free, data is refused with ENOSPC before anything changes, and
 * what needs no new data cluster goes on (FR-023). It stays full.
 */
static bool v1_fill(void)
{
	char name[32];
	long long n;
	int k;

	/* free clusters in many places take many files */
	for (k = 0; k < 400 && v1_avail() > 0; k++) {
		snprintf(name, sizeof(name), "fill%03d", k);
		if (!access(v1_path(name), F_OK))
			continue;	/* filled for the second time */
		if (!v1_new(name, 0, 1))
			return false;
		for (n = v1_avail(); n; n /= 2)
			if (!truncate(v1_path(name), n * V1X_CLUSTER))
				break;
		if (!v1_sync())
			return false;
	}
	return !v1_avail() || v1_fail("clusters left after", name, 0);
}

/*
 * Data written until it does not fit, some of it not yet on the volume: all
 * that was accepted must reach it, and all that statfs shows can be used in
 * the end. fill000 gives @room clusters back for it. Files of @len bytes, at
 * most a cluster: the free ones lie in many places, and a file takes a whole
 * one however small it is.
 */
static bool v1_accepted(int room, size_t len)
{
	int i, n = 0, before = -1, got, pass;
	char name[32] = "last";
	struct stat st;

	if (stat(v1_path("fill000"), &st) ||
	    !v1_cut("fill000", st.st_size - (off_t)room * V1X_CLUSTER) ||
	    !v1_mkdir("last") || !v1_sync())
		return v1_fail("room from", "fill000", errno);
	got = v1_avail();
	if (got < room - 8 || got > room) {
		snprintf(v1_why, sizeof(v1_why), "%d clusters free, not %d", got,
			 room);
		return false;
	}
	/* again when the data accepted before is on the volume */
	for (pass = 0; n > before; pass++) {
		before = n;
		while (n <= 2 * room) {
			snprintf(name, sizeof(name), "last/%04d", n);
			errno = 0;
			if (!v1_put(name, O_CREAT, 0, len, n + 1))
				break;
			n++;
		}
		if (errno != ENOSPC || n > 2 * room)
			return v1_fail("write", name, errno);
		v1_why[0] = 0;
		if (!v1_sync())
			return false;	/* some of it was lost */
	}
	printf("%s: %d of %d free clusters written in %d passes\n", v1_top, n,
	       got, pass);
	/* new names take pages, 12 or more to a page of 16 KiB */
	if (n < got - got / 40 - 6 || !v1_cold())
		return v1_fail("too few clusters written of", "last", 0);
	for (i = 0; i < n; i++) {
		snprintf(name, sizeof(name), "last/%04d", i);
		if (!v1_size(name, len) || !v1_is(name, 0, len, i + 1))
			return false;
	}
	return true;
}

/* the files of v1_accepted() and their clusters go again */
static bool v1_last_rm(void)
{
	char name[32];
	int i;

	for (i = 0; i < 1000; i++) {
		snprintf(name, sizeof(name), "last/%04d", i);
		if (unlink(v1_path(name)))
			break;
	}
	return v1_do("rmdir", "last", rmdir(v1_path("last"))) && v1_sync();
}

static void v1x_full(const char *mnt, void (*drop)(void),
		     void (*res)(const char *step, bool ok, const char *why))
{
	int fd;

#define V1(step, cond) \
	(v1_why[0] = 0, res(step, cond, v1_why))
	snprintf(v1_top, sizeof(v1_top), "%s", mnt);
	v1_model = false;
	v1_drop = drop;
	V1("files before", v1_mkdir("") && v1_new("full.bin", 100000, 3) &&
	   v1_mkdir("from") && v1_mkdir("to") && v1_new("from/a", 66000, 5));
	V1("filled", v1_fill());
	V1("all accepted data written", v1_accepted(200, V1X_CLUSTER));
	V1("deleted on the full volume", v1_last_rm());
	V1("filled again", v1_fill());
	V1("all accepted small files written", v1_accepted(200, 1000));
	V1("small files deleted", v1_last_rm());
	V1("filled for the last time", v1_fill());
	V1("no data past the clusters a file has",
	   v1_refused("write past the last cluster of", "full.bin",
		      v1_put("full.bin", 0, 131072, 10, 7) ? 0 : -1, ENOSPC) &&
	   v1_refused("truncate", "full.bin",
		      truncate(v1_path("full.bin"), 200000), ENOSPC) &&
	   v1_size("full.bin", 100000));
	V1("changes within the clusters a file has",
	   v1_put("full.bin", 0, 70000, 5000, 7) &&
	   v1_put("full.bin", 0, 100000, 100, 11) && v1_cold() &&
	   v1_size("full.bin", 100100) && v1_is("full.bin", 0, 70000, 3) &&
	   v1_is("full.bin", 70000, 5000, 7) && v1_is("full.bin", 100000, 100, 11));
	V1("names, moves and folders",
	   v1_new("name", 0, 1) && v1_mkdir("from/sub") &&
	   v1_mv("from/a", "to/b") && v1_is("to/b", 0, 66000, 5) &&
	   v1_mv("name", "from/a") && v1_mv("from/sub", "to/sub") &&
	   v1_mv("from/a", "full2") && v1_mv("full2", "to/b") &&
	   v1_size("to/b", 0) && v1_do("rmdir", "from", rmdir(v1_path("from"))));
	fd = open(v1_path("to/b"), O_CREAT | O_WRONLY | O_APPEND, 0644);
	V1("the clusters of a replaced file are free again",
	   v1_sync() && v1_do("open", "to/b", fd) &&
	   v1_fdput(fd, "to/b", 0, 50, 13) && v1_do("fsync", "to/b", fsync(fd)));
	if (fd >= 0)
		close(fd);
#undef V1
}

#ifdef V1X_RW_MAIN
static int v1_bad;

static void v1_print(const char *step, bool ok, const char *why)
{
	if (!ok)
		printf("%s: %s\n", step, why);
	v1_bad += !ok;
}

int main(int argc, char **argv)
{
	if (argc != 4)
		return 2;
	if (!strcmp(argv[1], "full"))
		v1x_full(argv[2], NULL, v1_print);
	else
		v1x_steps(argv[2], !strcmp(argv[3], "model"), NULL, v1_print);
	return !!v1_bad;
}
#endif
#endif
