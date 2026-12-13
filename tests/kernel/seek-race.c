// SPDX-License-Identifier: GPL-2.0-only
/*
 * seek-race.c - the guest side of tests/kernel/seek-race.sh (the fixes
 * 36d5d1c and 20d5ea6): on a writable mount, SEEK_HOLE walks a file of
 * more than 1,024 runs (the kernel lets its lock go every 1,024 runs)
 * while another process commits again and again (write + fsync), and
 * unlink and rename of a linked file run across commits too.
 *
 * Usage (in the guest, as a soak command): seek-race DIR SECONDS
 * Exit status: 0 done (the kernel's reports are what counts), 1 setup.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RUNS	1600	/* clusters of the fragmented file, each a run */
#define BLK	4096

static char blk[BLK];

static int path(char *out, size_t n, const char *dir, const char *name)
{
	return snprintf(out, n, "%s/%s", dir, name) >= (int)n ? -1 : 0;
}

/* A and B written one block at a time, each block fsynced: A's clusters
 * alternate with B's on the disk, so every block of A is a run of its own
 */
static int fragment(const char *dir)
{
	char pa[512], pb[512];
	int a, b, i;

	if (path(pa, sizeof(pa), dir, "frag-a") ||
	    path(pb, sizeof(pb), dir, "frag-b"))
		return -1;
	a = open(pa, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	b = open(pb, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (a < 0 || b < 0)
		return -1;
	for (i = 0; i < RUNS; i++) {
		memset(blk, i & 0xFF, sizeof(blk));
		if (pwrite(a, blk, BLK, (off_t)i * BLK) != BLK || fsync(a) ||
		    pwrite(b, blk, BLK, (off_t)i * BLK) != BLK || fsync(b)) {
			fprintf(stderr, "seek-race: write %d: %s\n", i,
				strerror(errno));
			break;
		}
	}
	close(a);
	close(b);
	printf("seek-race: fragmented file of %d blocks written\n", i);
	return i ? 0 : -1;
}

/* commits as fast as they come: a write and an fsync of another file */
static void committer(const char *dir, time_t end)
{
	char pc[512];
	int c;

	if (path(pc, sizeof(pc), dir, "commit-c"))
		_exit(1);
	c = open(pc, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (c < 0)
		_exit(1);
	while (time(NULL) < end) {
		if (pwrite(c, blk, BLK, 0) != BLK || fsync(c))
			break;
	}
	close(c);
	_exit(0);
}

/* unlink and rename over names of a linked file (20d5ea6) */
static void linker(const char *dir, time_t end)
{
	char p1[512], p2[512], p3[512];
	unsigned long n = 0;
	int fd;

	if (path(p1, sizeof(p1), dir, "link-1") ||
	    path(p2, sizeof(p2), dir, "link-2") ||
	    path(p3, sizeof(p3), dir, "link-3"))
		_exit(1);
	while (time(NULL) < end) {
		fd = open(p1, O_CREAT | O_WRONLY, 0644);
		if (fd >= 0) {
			if (pwrite(fd, blk, 16, 0) != 16) {}
			fsync(fd);
			close(fd);
		}
		if (link(p1, p2) && errno != EEXIST)
			break;	/* ReFS 3.4 has no hard links */
		if (link(p1, p3) && errno != EEXIST)
			break;
		unlink(p2);		/* other names stay */
		rename(p1, p3);		/* over a name of the same file */
		unlink(p3);
		n++;
	}
	printf("seek-race: %lu link rounds\n", n);
	_exit(0);
}

int main(int argc, char **argv)
{
	unsigned long seeks = 0, holes = 0;
	time_t end;
	pid_t c, l;
	char pa[512];
	int a, st;

	if (argc != 3)
		return 1;
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (fragment(argv[1]) || path(pa, sizeof(pa), argv[1], "frag-a"))
		return 1;
	end = time(NULL) + atoi(argv[2]);
	c = fork();
	if (!c)
		committer(argv[1], end);
	l = fork();
	if (!l)
		linker(argv[1], end);
	a = open(pa, O_RDONLY);
	if (a < 0)
		return 1;
	while (time(NULL) < end) {
		off_t h = lseek(a, 0, SEEK_HOLE);

		seeks++;
		if (h == (off_t)RUNS * BLK)
			holes++;
		lseek(a, 0, SEEK_DATA);
	}
	close(a);
	waitpid(c, &st, 0);
	waitpid(l, &st, 0);
	printf("seek-race: %lu SEEK_HOLE walks, %lu ended at the size\n",
	       seeks, holes);
	return 0;
}
