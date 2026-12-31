/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * small-rw.h: small pieces of data on a nearly full volume of 64 KiB
 * clusters. Each piece takes a whole cluster, and all before it that the file
 * did not have, so the bytes that wait for writeback say little about the
 * clusters they need: whatever write(2) or a store in a mapping accepted
 * must reach the volume. Run by the init, and through refs-fuse when built
 * with -x c -DSMALL_RW_MAIN.
 */
#ifndef SMALL_RW_H
#define SMALL_RW_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#define SR_CLUSTER	65536
#define SR_ROOM		400	/* clusters left free */
#define SR_PIECES	1000	/* more pieces than that */
#define SR_LEN		3500	/* the bytes of one, too many for a record */
#define SR_GAP		20	/* clusters before the piece in a file */
#define SR_AT		20000	/* where in its cluster, a file with many */

static char sr_top[PATH_MAX], sr_why[192];
static void (*sr_drop)(void);
static sigjmp_buf sr_jmp;

static const char *sr_path(const char *name)
{
	static char buf[PATH_MAX + 64];

	snprintf(buf, sizeof(buf), "%s/%s", sr_top, name);
	return buf;
}

/* the first thing that went wrong in a step is kept */
static bool sr_fail(const char *what, int n, int err)
{
	if (!sr_why[0])
		snprintf(sr_why, sizeof(sr_why), "%s %d: %s", what, n,
			 err ? strerror(err) : "wrong");
	return false;
}

static long long sr_avail(void)
{
	struct statfs sf;

	if (statfs(sr_top, &sf))
		return -1;
	return (long long)sf.f_bavail * sf.f_bsize / SR_CLUSTER;
}

/* All of it on the volume: a writeback that found no cluster fails here */
static bool sr_sync(void)
{
	int fd = open(sr_top, O_RDONLY | O_DIRECTORY);
	bool ok = fd >= 0 && !syncfs(fd) && !fsync(fd);
	int err = errno;

	if (fd >= 0)
		close(fd);
	return ok || sr_fail("sync", 0, err);
}

/* One big file until the volume is full, then SR_ROOM clusters of it back */
static bool sr_fill(void)
{
	static unsigned char buf[SR_CLUSTER];
	int fd = open(sr_path("big"), O_CREAT | O_WRONLY | O_APPEND, 0644);
	long long n = 0, before = -1;
	ssize_t w;
	bool ok = fd >= 0;
	int err = errno;

	memset(buf, 0x5a, sizeof(buf));
	/* again when what was accepted before is on the volume */
	while (ok && n > before) {
		before = n;
		/* the driver may take a part, then the next call says why */
		while ((w = write(fd, buf, sizeof(buf))) > 0)
			n += w == sizeof(buf);
		err = errno;
		ok = err == ENOSPC && !fsync(fd);
	}
	/* what no write can take is not shown as free */
	if (ok && sr_avail() > 0) {
		close(fd);
		return sr_fail("free clusters shown when full",
			       (int)sr_avail(), 0);
	}
	ok = ok && n > SR_ROOM &&
	     !ftruncate(fd, (off_t)(n - SR_ROOM) * SR_CLUSTER);
	if (fd >= 0)
		close(fd);
	return ok ? sr_sync() : sr_fail("fill, clusters", (int)n, err);
}

static void sr_piece(unsigned char *b, int i)
{
	int k;

	for (k = 0; k < SR_LEN; k++)
		b[k] = (unsigned char)((k + 1) * (2 * i + 3) + (i >> 7));
}

static bool sr_same(int fd, off_t pos, int i)
{
	unsigned char b[SR_LEN], want[SR_LEN];

	sr_piece(want, i);
	return pread(fd, b, sizeof(b), pos) == sizeof(b) &&
	       !memcmp(b, want, sizeof(b));
}

/* A file for each piece, @gap clusters after its start; @got: accepted ones */
static bool sr_files(int gap, int *got)
{
	const off_t pos = (off_t)gap * SR_CLUSTER;
	unsigned char b[SR_LEN];
	char name[32];
	int i, fd, err = 0;
	bool ok;

	if (mkdir(sr_path("s"), 0755))
		return sr_fail("mkdir", 0, errno);
	for (i = 0; i < SR_PIECES; i++) {
		snprintf(name, sizeof(name), "s/%04d", i);
		fd = open(sr_path(name), O_CREAT | O_EXCL | O_WRONLY, 0644);
		if (fd < 0) {
			err = errno;
			break;
		}
		sr_piece(b, i);
		errno = 0;
		ok = pwrite(fd, b, sizeof(b), pos) == sizeof(b);
		err = errno;
		close(fd);
		if (!ok)
			break;
	}
	*got = i;
	if (err != ENOSPC && i < SR_PIECES)
		return sr_fail("file", i, err);
	if (!sr_sync())
		return false;
	if (sr_drop)
		sr_drop();
	for (i = 0; i < *got; i++) {
		snprintf(name, sizeof(name), "s/%04d", i);
		fd = open(sr_path(name), O_RDONLY);
		ok = fd >= 0 && sr_same(fd, pos, i);
		if (fd >= 0)
			close(fd);
		if (!ok)
			return sr_fail("content of file", i, 0);
	}
	return true;
}

static bool sr_files_rm(void)
{
	char name[32];
	int i;

	for (i = 0; i < SR_PIECES; i++) {
		snprintf(name, sizeof(name), "s/%04d", i);
		if (unlink(sr_path(name)) && errno != ENOENT)
			return sr_fail("unlink", i, errno);
	}
	return rmdir(sr_path("s")) ? sr_fail("rmdir", 0, errno) : sr_sync();
}

static void sr_bus(int sig)
{
	(void)sig;
	siglongjmp(sr_jmp, 1);
}

/* A piece in each cluster of a file that has them, but nothing in them */
static bool sr_grown(const char *name, bool map)
{
	const int n = SR_ROOM * 3 / 4;
	const size_t len = (size_t)n * SR_CLUSTER;
	struct sigaction sa = { .sa_handler = sr_bus }, old;
	unsigned char b[SR_LEN], *volatile p = MAP_FAILED;
	int fd = open(sr_path(name), O_CREAT | O_EXCL | O_RDWR, 0644);
	volatile int i;
	int k;

	if (fd < 0 || ftruncate(fd, len)) {
		sr_fail("grown file", 0, errno);
		if (fd >= 0)
			close(fd);	/* or the umount is busy */
		return false;
	}
	if (map) {
		p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (p == MAP_FAILED)
			return sr_fail("mmap", 0, errno);
	}
	sigaction(SIGBUS, &sa, &old);
	for (i = 0; i < n; i++) {
		off_t pos = (off_t)i * SR_CLUSTER + SR_AT;

		sr_piece(b, i);
		if (!map) {
			if (pwrite(fd, b, sizeof(b), pos) != sizeof(b))
				return sr_fail("write", i, errno);
			continue;
		}
		if (sigsetjmp(sr_jmp, 1))
			return sr_fail("store", i, ENOSPC);
		memcpy((unsigned char *)p + pos, b, sizeof(b));
	}
	sigaction(SIGBUS, &old, NULL);
	if (fsync(fd))
		return sr_fail("fsync", 0, errno);
	if (map)
		munmap(p, len);
	if (!sr_sync())
		return false;
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	for (k = 0; k < n; k++)
		if (!sr_same(fd, (off_t)k * SR_CLUSTER + SR_AT, k))
			return sr_fail("content of piece", k, 0);
	close(fd);
	if (unlink(sr_path(name)))
		return sr_fail("unlink", 0, errno);
	return sr_sync();
}

/* Times set (cp -p, tar) while the data wait stay, the writeback keeps them */
static bool sr_times(void)
{
	const struct timespec ts[2] = { { 1500000007, 700 },
					{ 1500000000, 123456700 } };
	int fd = open(sr_path("times"), O_CREAT | O_EXCL | O_RDWR, 0644);
	unsigned char b[SR_LEN];
	struct stat st;

	sr_piece(b, 1);
	if (fd < 0 || pwrite(fd, b, sizeof(b), 0) != sizeof(b) ||
	    futimens(fd, ts))
		return sr_fail("file", 0, errno);
	close(fd);
	if (!sr_sync())
		return false;
	if (sr_drop)
		sr_drop();
	if (stat(sr_path("times"), &st))
		return sr_fail("stat", 0, errno);
	if (st.st_mtim.tv_sec != ts[1].tv_sec ||
	    st.st_mtim.tv_nsec != ts[1].tv_nsec)
		return sr_fail("time of the last write", 0, 0);
	return unlink(sr_path("times")) ? sr_fail("unlink", 0, errno) :
					  sr_sync();
}

/* What needs more clusters than there are is refused, and nothing is lost */
static bool sr_far(void)
{
	const off_t far = 2LL * SR_ROOM * SR_CLUSTER;
	int fd = open(sr_path("far"), O_CREAT | O_EXCL | O_RDWR, 0644);
	unsigned char b[SR_LEN];

	sr_piece(b, 1);
	if (fd < 0 || pwrite(fd, b, sizeof(b), 0) != sizeof(b))
		return sr_fail("file", 0, errno);
	if (pwrite(fd, b, 1, far) >= 0 || errno != ENOSPC)
		return sr_fail("write far past the end", 0, errno);
	if (!ftruncate(fd, far) || errno != ENOSPC)
		return sr_fail("truncate far past the end", 0, errno);
	if (!fallocate(fd, 0, 0, far) || errno != ENOSPC)
		return sr_fail("fallocate", 0, errno);
	if (!sr_sync())
		return false;
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	if (!sr_same(fd, 0, 1) || lseek(fd, 0, SEEK_END) != sizeof(b))
		return sr_fail("content after it", 0, 0);
	close(fd);
	return unlink(sr_path("far")) ? sr_fail("unlink", 0, errno) : sr_sync();
}

/*
 * The steps, each reported through @res; @drop: makes the kernel forget what
 * it cached, or NULL
 */
static void small_rw(const char *mnt, void (*drop)(void),
		     void (*res)(const char *step, bool ok, const char *why))
{
	int files = 0, gaps = 0;

#define SR(step, cond) \
	(sr_why[0] = 0, res(step, cond, sr_why))
	/* pages of metadata and their spare room come out of the free ones */
#define SR_MOST(n, each) \
	(((n) * (each) >= SR_ROOM / 2 && (n) * (each) <= SR_ROOM) || \
	 sr_fail("accepted", n, 0))
	snprintf(sr_top, sizeof(sr_top), "%s", mnt);
	sr_drop = drop;
	SR("times set before the writeback", sr_times());
	SR("nearly full", sr_fill());
	SR("far past the end is refused", sr_far());
	SR("small files accepted are written", sr_files(0, &files));
	SR("small files: no fewer than fit", SR_MOST(files, 1));
	SR("small files deleted", sr_files_rm());
	SR("files with a gap accepted are written", sr_files(SR_GAP, &gaps));
	SR("files with a gap: no fewer than fit", SR_MOST(gaps, SR_GAP + 1));
	SR("files with a gap deleted", sr_files_rm());
	SR("pieces in a grown file", sr_grown("grown", false));
	SR("pieces of a mapping", sr_grown("mapped", true));
	printf("%s: accepted: %d files, %d with a gap, %lld clusters free\n",
	       sr_top, files, gaps, sr_avail());
#undef SR
#undef SR_MOST
}

#ifdef SMALL_RW_MAIN
static int sr_bad;

static void sr_print(const char *step, bool ok, const char *why)
{
	if (!ok)
		printf("%s: %s\n", step, why);
	sr_bad += !ok;
}

int main(int argc, char **argv)
{
	if (argc != 2)
		return 2;
	small_rw(argv[1], NULL, sr_print);
	return !!sr_bad;
}
#endif
#endif
