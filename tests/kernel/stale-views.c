// SPDX-License-Identifier: GPL-2.0-only
/*
 * stale-views.c - the guest side of tests/kernel/stale-views.sh (spec 042
 * FR-020, T014, T015): the five stale views a commit of the writer could
 * leave on a read-write mount, each as a sequence that read wrong data,
 * failed or used freed memory before its fix, run on a writable mount:
 *  1. the stream folder's mirror listing is built again after a commit
 *     (7f55735, refs_sdir.c);
 *  2. xattr reads of a file whose record a second name moved
 *     (refs_kns_prepare_read(), 7f55735);
 *  3. writes into a file made in the open transaction while commits run
 *     (refs_write_begin(), 7f55735);
 *  4. readahead while commits run (refs_readahead(), 7f55735);
 *  5. virtual inodes of the stream folder after a rename, a move, a second
 *     name, an unlink of one name and a delete of their owner, each
 *     followed by a commit (refs_sdir_owner(), refs_sdir_revalidate()):
 *     an open stream file reads its owner's stream or fails with ENOENT,
 *     never another file's; a path of the stream folder names the owner
 *     that has that name now.
 *  6. the data markers of spec 090 while commits run: FIEMAP of a file of
 *     many extents (the lock let go for every extent handed over), the
 *     marker xattrs, FS_IOC_GETFLAGS and statx; FIEMAP used the volume a
 *     commit had freed (KASAN slab-use-after-free in refs_refcount_known(),
 *     beta3 gate soak; refs_fiemap()).
 *  7. chmod and chown while commits run: on a 3.14 mount with -o wsl they
 *     write WSL's EAs (spec 050 FR-019); setattr read the volume's version
 *     without the lock, from a volume a commit may have freed
 *     (refs_kns_wsl()). Elsewhere chown refuses (EPERM) and chmod runs.
 *     A -o wsl mount runs case 7 alone.
 *  8. a process killed in fsync(2) while the caches drop: its commit read
 *     the volume again, the read waited killably and failed with the
 *     signal, and writing stopped for the whole mount (-EIO, beta5 gate on
 *     3.4; refs_bdev_folio()). It drops the caches in both rounds.
 * Every sequence runs twice, the second time with the caches dropped
 * between the change and the reads. Names and contents are invented.
 *
 * Usage (in the guest, as a soak command): stale-views MOUNT SECONDS
 * Prints one line per failed check and "stale-views: N checks, M failed";
 * exit status 0 when it ran (the kernel's reports count too), 1 setup.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define SDIR	".refs-streams"

static const char *mnt;
static char work[256];		/* MOUNT/sv<round> */
static char sf[256];		/* MOUNT/.refs-streams/sv<round> */
static int checks, failed, round_drop;
static int wsl_mnt;		/* mounted with -o wsl: case 7 alone */
static int links_ok;		/* 3.7 and 3.14; 3.4 refuses hard links */

static void check(int ok, const char *fmt, ...)
{
	va_list ap;

	checks++;
	if (ok)
		return;
	failed++;
	printf("stale-views: FAIL (round %d): ", round_drop);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	fflush(stdout);
}

static const char *pth(char *buf, size_t n, const char *base, const char *rel)
{
	snprintf(buf, n, "%s/%s", base, rel);
	return buf;
}

static int put(const char *rel, const char *data)
{
	char p[512];
	int fd = open(pth(p, sizeof(p), work, rel), O_CREAT | O_TRUNC | O_WRONLY,
		      0644);
	ssize_t n = (ssize_t)strlen(data);
	int ok = fd >= 0 && write(fd, data, n) == n;

	if (fd >= 0)
		close(fd);
	return ok ? 0 : -1;
}

/* a named stream: the xattr user.<name> of the stream folder mode */
static int sset(const char *rel, const char *sname, const char *data)
{
	char p[512], x[64];

	snprintf(x, sizeof(x), "user.%s", sname);
	return setxattr(pth(p, sizeof(p), work, rel), x, data, strlen(data), 0);
}

/* fsync of a file commits the open transaction (spec 038 FR-011) */
static void commit(const char *rel)
{
	char p[512];
	int fd = open(pth(p, sizeof(p), work, rel), O_RDONLY);

	if (fd >= 0) {
		fsync(fd);
		close(fd);
	}
}

/* the page caches and the slab caches dropped, in both rounds */
static void drop_now(void)
{
	int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);

	if (fd >= 0) {
		if (write(fd, "3", 1) != 1)
			perror("drop_caches");
		close(fd);
	}
}

static void drop(void)
{
	if (!round_drop)
		return;
	sync();
	drop_now();
}

/* @fd's content (the page cache dropped first), or "" with errno set */
static const char *fdread(int fd, char *buf, size_t n)
{
	ssize_t r;

	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	r = pread(fd, buf, n - 1, 0);
	if (r < 0) {
		buf[0] = 0;
		return buf;
	}
	buf[r] = 0;
	errno = 0;
	return buf;
}

/* a stream file of the stream folder by its path; "" with errno set */
static const char *sread(const char *rel, char *buf, size_t n)
{
	char p[512];
	int fd = open(pth(p, sizeof(p), sf, rel), O_RDONLY);
	int e;

	if (fd < 0) {
		buf[0] = 0;
		return buf;
	}
	fdread(fd, buf, n);
	e = errno;
	close(fd);
	errno = e;
	return buf;
}

static int sopen(const char *rel)
{
	char p[512];

	return open(pth(p, sizeof(p), sf, rel), O_RDONLY);
}

static int sgone(const char *rel)
{
	char p[512];
	struct stat st;

	return stat(pth(p, sizeof(p), sf, rel), &st) == -1 && errno == ENOENT;
}

/* does the listing of the stream folder's @rel hold @name */
static int slists(const char *rel, const char *name)
{
	char p[512];
	DIR *d = opendir(pth(p, sizeof(p), sf, rel));
	struct dirent *de;
	int found = 0;

	while (d && (de = readdir(d)))
		found |= !strcmp(de->d_name, name);
	if (d)
		closedir(d);
	return found;
}

/* case 1: the mirror listing after a commit, and with open changes */
static void case_mirror(void)
{
	check(slists("D", "a0") && !slists("D", "n1"),
	      "1: the mirror lists a0 (it has a stream), not n1");
	put("D/n1", "");
	sset("D/n1", "s", "nu");
	commit("D/n1");
	drop();
	check(slists("D", "n1"), "1: the mirror lists n1 after a commit");
	put("D/n2", "");
	sset("D/n2", "s", "nu2");
	check(slists("D", "n2"), "1: the mirror lists n2 with open changes");
}

/* case 2: xattr reads of a file whose record a second name moved */
static void case_xattr(void)
{
	char v[64] = "";
	ssize_t r;

	put("D/q", "q-data");
	sset("D/q", "s", "kappa");
	commit("D/q");
	if (!links_ok)
		return;
	{
		char a[512], b[512];

		check(link(pth(a, sizeof(a), work, "D/q"),
			   pth(b, sizeof(b), work, "D/q2")) == 0,
		      "2: link D/q D/q2: %s", strerror(errno));
	}
	commit("D/q");
	drop();
	{
		char p[512], list[256];

		r = getxattr(pth(p, sizeof(p), work, "D/q"), "user.s", v,
			     sizeof(v) - 1);
		v[r > 0 ? r : 0] = 0;
		check(r == 5 && !strcmp(v, "kappa"),
		      "2: getxattr after a second name: %zd %s", r,
		      r < 0 ? strerror(errno) : v);
		r = listxattr(p, list, sizeof(list));
		check(r > 0 && memmem(list, r, "user.s", 7),
		      "2: listxattr after a second name: %zd %s", r,
		      r < 0 ? strerror(errno) : "");
	}
}

/* cases 3 and 4: writes and readahead while another process commits */
static void case_race(int secs)
{
	static char blk[65536], got[65536];
	time_t end = time(NULL) + secs;
	char p[512], c[512];
	pid_t pid;
	int fd, i, bad = 0, n = 0;

	pth(c, sizeof(c), work, "commits");
	pid = fork();
	if (pid == 0) {
		while (time(NULL) < end) {
			fd = open(c, O_CREAT | O_WRONLY | O_APPEND, 0644);
			if (fd >= 0) {
				if (write(fd, "c", 1) != 1)
					_exit(1);
				fsync(fd);
				close(fd);
			}
		}
		_exit(0);
	}
	/* 3: files made in the open transaction, written across commits */
	while (time(NULL) < end && n < 200) {
		char nm[16];

		snprintf(nm, sizeof(nm), "w%d", n);
		pth(p, sizeof(p), work, nm);
		fd = open(p, O_CREAT | O_EXCL | O_RDWR, 0644);
		if (fd < 0)
			break;
		for (i = 0; i < 8; i++) {
			memset(blk, 'a' + (n + i) % 26, sizeof(blk));
			if (pwrite(fd, blk, sizeof(blk), (off_t)i * sizeof(blk)) !=
			    (ssize_t)sizeof(blk))
				bad++;
		}
		for (i = 0; i < 8; i++) {
			posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
			if (pread(fd, got, sizeof(got), (off_t)i * sizeof(got)) !=
			    (ssize_t)sizeof(got) || got[0] != 'a' + (n + i) % 26 ||
			    got[sizeof(got) - 1] != got[0])
				bad++;
		}
		close(fd);
		unlink(p);
		n++;
	}
	check(!bad, "3: writes across commits: %d bad blocks in %d files", bad, n);
	/* 4: readahead of a 4 MiB file while commits run */
	pth(p, sizeof(p), work, "ra");
	fd = open(p, O_CREAT | O_TRUNC | O_RDWR, 0644);
	bad = 0;
	for (i = 0; fd >= 0 && i < 64; i++) {
		memset(blk, 'A' + i % 26, sizeof(blk));
		if (pwrite(fd, blk, sizeof(blk), (off_t)i * sizeof(blk)) !=
		    (ssize_t)sizeof(blk))
			bad++;
	}
	if (fd >= 0)
		fsync(fd);
	n = 0;
	end = time(NULL) + secs;
	while (fd >= 0 && time(NULL) < end) {
		posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
		readahead(fd, 0, 64 * sizeof(blk));
		for (i = 0; i < 64; i++)
			if (pread(fd, got, sizeof(got), (off_t)i * sizeof(got)) !=
			    (ssize_t)sizeof(got) || got[0] != 'A' + i % 26 ||
			    got[sizeof(got) - 1] != got[0])
				bad++;
		n++;
	}
	if (fd >= 0)
		close(fd);
	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
	check(fd >= 0 && !bad, "4: readahead across commits: %d bad blocks in %d passes",
	      bad, n);
}

/*
 * 6: the markers while another process commits. The file has one 4 KiB
 * block in every 16 KiB, so FIEMAP hands over (and lets the lock go for)
 * one extent per block; its user buffer is mapped again each pass, so
 * every copy faults. A fresh volume shares no clusters: no extent may say
 * SHARED, system.refs_shared is 0, nothing is compressed.
 */
#define MK_BLOCKS	256
#define MK_EXT		(MK_BLOCKS + 8)

static void case_markers(int secs)
{
	size_t fsz = sizeof(struct fiemap) + MK_EXT * sizeof(struct fiemap_extent);
	static const char *const what[5] = { "FIEMAP", "system.refs_shared",
		"system.refs_compressed", "FS_IOC_GETFLAGS", "statx" };
	int fd, i, bad[5] = { 0 }, passes = 0, shared = 0, lasts = 0;
	int fiemap_on = 1;	/* FUSE has no FIEMAP */
	static char blk[4096];
	time_t end;
	struct statx stx;
	char p[512], c[512], v[32];
	unsigned int fl;
	pid_t pid;
	ssize_t r;

	pth(p, sizeof(p), work, "mk");
	fd = open(p, O_CREAT | O_TRUNC | O_RDWR, 0644);
	check(fd >= 0, "6: create mk: %s", strerror(errno));
	if (fd < 0)
		return;
	for (i = 0; i < MK_BLOCKS; i++) {
		memset(blk, 'k' + i % 8, sizeof(blk));
		if (pwrite(fd, blk, sizeof(blk), (off_t)i * 4 * sizeof(blk)) !=
		    (ssize_t)sizeof(blk))
			bad[0]++;
	}
	fsync(fd);
	check(!bad[0], "6: %d blocks of mk not written", bad[0]);
	bad[0] = 0;
	end = time(NULL) + secs;	/* the writes above can take that long */
	pth(c, sizeof(c), work, "commits6");
	pid = fork();
	if (pid == 0) {
		int cfd;

		/* each fsync commits: the volume is opened again each time */
		while (time(NULL) < end) {
			cfd = open(c, O_CREAT | O_WRONLY | O_APPEND, 0644);
			if (cfd >= 0) {
				if (write(cfd, "m", 1) != 1)
					_exit(1);
				fsync(cfd);
				close(cfd);
			}
		}
		_exit(0);
	}
	while (time(NULL) < end) {
		struct fiemap *fm = MAP_FAILED;

		if (fiemap_on)
			fm = mmap(NULL, fsz, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (fm != MAP_FAILED) {
			fm->fm_start = 0;
			fm->fm_length = FIEMAP_MAX_OFFSET;
			fm->fm_flags = 0;	/* refs_fiemap() takes none */
			fm->fm_extent_count = MK_EXT;
			/* the extents' pages unmapped again: the copies fault */
			madvise((char *)fm + 4096, fsz - 4096, MADV_DONTNEED);
			if (ioctl(fd, FS_IOC_FIEMAP, fm)) {
				if (!passes && (errno == EOPNOTSUPP ||
						errno == ENOTTY)) {
					printf("stale-views: 6: no FIEMAP here\n");
					fiemap_on = 0;
				} else {
					bad[0]++;
				}
			} else if (!fm->fm_mapped_extents) {
				bad[0]++;
			} else {
				for (i = 0; i < (int)fm->fm_mapped_extents; i++)
					shared += !!(fm->fm_extents[i].fe_flags &
						     FIEMAP_EXTENT_SHARED);
				lasts += !!(fm->fm_extents[fm->fm_mapped_extents - 1].fe_flags &
					    FIEMAP_EXTENT_LAST);
				if (!passes)
					printf("stale-views: 6: %u extents\n",
					       fm->fm_mapped_extents);
			}
			munmap(fm, fsz);
		}
		r = fgetxattr(fd, "system.refs_shared", v, sizeof(v) - 1);
		if (r >= 0)
			v[r] = 0;
		bad[1] += r < 0 || strcmp(v, "0");
		r = fgetxattr(fd, "system.refs_compressed", v, sizeof(v) - 1);
		if (r >= 0)
			v[r] = 0;
		bad[2] += r < 0 || strcmp(v, "0");
		fl = ~0U;
		bad[3] += ioctl(fd, FS_IOC_GETFLAGS, &fl) || (fl & FS_COMPR_FL);
		bad[4] += statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &stx) ||
			  (stx.stx_attributes & STATX_ATTR_COMPRESSED);
		passes++;
	}
	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
	close(fd);
	check(passes > 0, "6: no pass of the markers");
	for (i = 0; i < 5; i++)
		check(!bad[i], "6: %s across commits: %d failed in %d passes",
		      what[i], bad[i], passes);
	check(!fiemap_on || lasts == passes,
	      "6: FIEMAP: the last extent flagged in %d of %d passes", lasts,
	      passes);
	check(!shared, "6: %d extents said SHARED on a volume without clones",
	      shared);
}

/*
 * 7: chmod and chown of one file while another process commits. With -o
 * wsl on 3.14 both go into the $LX EAs and must succeed every pass, the
 * last values read back; elsewhere chown is EPERM and chmod (0644 and
 * 0444, the read-only attribute) succeeds.
 */
static void case_owner(int secs)
{
	int i, passes = 0, bad_mod = 0, bad_own = 0, own_ok = 0;
	struct stat st;
	time_t end;
	char p[512], c[512];
	pid_t pid;

	pth(p, sizeof(p), work, "own");
	i = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	check(i >= 0, "7: create own: %s", strerror(errno));
	if (i < 0)
		return;
	close(i);
	commit("own");
	end = time(NULL) + secs;
	pth(c, sizeof(c), work, "commits7");
	pid = fork();
	if (pid == 0) {
		int cfd;

		while (time(NULL) < end) {
			cfd = open(c, O_CREAT | O_WRONLY | O_APPEND, 0644);
			if (cfd >= 0) {
				if (write(cfd, "o", 1) != 1)
					_exit(1);
				fsync(cfd);
				close(cfd);
			}
		}
		_exit(0);
	}
	while (time(NULL) < end) {
		/* without wsl the mode maps to the read-only attribute */
		mode_t m = passes & 1 ? (wsl_mnt ? 0640 : 0444) :
			   (wsl_mnt ? 0604 : 0644);
		/* a caller other than root may only give it to itself */
		uid_t u = getuid() ? getuid() : 1000 + passes % 7;
		gid_t g = getuid() ? getgid() : 1000 + passes % 7;

		bad_mod += chmod(p, m) != 0;
		if (!chown(p, u, g))
			own_ok++;
		else if (errno != EPERM || wsl_mnt)
			bad_own++;
		passes++;
	}
	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
	check(passes > 0, "7: no pass of chmod and chown");
	check(!bad_mod, "7: chmod across commits: %d failed in %d passes",
	      bad_mod, passes);
	check(!bad_own, "7: chown across commits: %d failed in %d passes",
	      bad_own, passes);
	check(!wsl_mnt || own_ok == passes,
	      "7: -o wsl: chown took effect in %d of %d passes", own_ok, passes);
	if (wsl_mnt && passes && !stat(p, &st)) {
		check((st.st_mode & 07777) == ((passes - 1) & 1 ? 0640 : 0604),
		      "7: -o wsl: mode %o after the last chmod", st.st_mode & 07777);
		check(st.st_uid == (getuid() ? getuid() :
				    (uid_t)(1000 + (passes - 1) % 7)),
		      "7: -o wsl: owner %u after the last chown",
		      (unsigned int)st.st_uid);
	}
}

/*
 * 8: a child appends and commits (fsync) without end, the caches drop,
 * the child is killed (SIGKILL) a little later, most often inside its
 * commit; then the mount must still make, write and commit a file
 */
static void case_killed(int secs)
{
	int kills = 0, bad = 0, err = 0, fd;
	time_t end = time(NULL) + secs;
	char c[512], p[512];
	pid_t pid;

	pth(c, sizeof(c), work, "commits8");
	pth(p, sizeof(p), work, "alive8");
	while (time(NULL) < end && !bad) {
		pid = fork();
		if (pid < 0)
			break;
		if (pid == 0) {
			int cfd;

			for (;;) {
				cfd = open(c, O_CREAT | O_WRONLY | O_APPEND, 0644);
				if (cfd < 0 || write(cfd, "k", 1) != 1)
					_exit(1);
				fsync(cfd);
				close(cfd);
			}
		}
		drop_now();
		usleep(kills % 20 * 500);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		kills++;
		fd = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0644);
		if (fd < 0 || write(fd, "alive", 5) != 5 || fsync(fd)) {
			err = errno;
			bad++;
		}
		if (fd >= 0)
			close(fd);
	}
	check(kills > 0, "8: no kill of a committing child");
	check(!bad, "8: writing stopped after %d kills in fsync: %s", kills,
	      strerror(err));
}

/*
 * Is @m mounted with the option wsl (/proc/self/mounts; refs-fuse's own
 * options are not listed there: STALE_VIEWS_WSL=1 says so)
 */
static int mounted_wsl(const char *m)
{
	char line[1024], dir[512], opts[512];
	const char *e = getenv("STALE_VIEWS_WSL");
	FILE *f;
	int on = 0;

	if (e && !strcmp(e, "1"))
		return 1;
	f = fopen("/proc/self/mounts", "r");
	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "%*s %511s %*s %511s", dir, opts) == 2 &&
		    !strcmp(dir, m))
			on = !!strstr(opts, "wsl");
	fclose(f);
	return on;
}

/* 5a: rename in the folder, the old name given to another file */
static void case_rename(void)
{
	char a[512], b[512], buf[64];
	int fd;

	put("D/a", "a-data");
	sset("D/a", "s", "alpha");
	put("D/c", "c-data");
	sset("D/c", "s", "gamma");
	commit("D/a");
	fd = sopen("D/a/s");
	check(fd >= 0 && !strcmp(fdread(fd, buf, sizeof(buf)), "alpha"),
	      "5a: open the stream of D/a");
	check(rename(pth(a, sizeof(a), work, "D/a"), pth(b, sizeof(b), work, "D/b")) == 0 &&
	      rename(pth(a, sizeof(a), work, "D/c"), pth(b, sizeof(b), work, "D/a")) == 0,
	      "5a: renames: %s", strerror(errno));
	commit("D/b");
	drop();
	if (fd >= 0) {
		fdread(fd, buf, sizeof(buf));
		check(!strcmp(buf, "alpha") || (!buf[0] && errno == ENOENT),
		      "5a: the open stream file after the renames: \"%s\" (%s)",
		      buf, strerror(errno));
		check(strcmp(buf, "gamma") != 0,
		      "5a: the open stream file reads the new D/a's stream");
		close(fd);
	}
	check(!strcmp(sread("D/b/s", buf, sizeof(buf)), "alpha"),
	      "5a: D/b/s: \"%s\" (%s)", buf, strerror(errno));
	check(!strcmp(sread("D/a/s", buf, sizeof(buf)), "gamma"),
	      "5a: D/a/s: \"%s\" (%s)", buf, strerror(errno));
	check(sgone("D/c"), "5a: D/c still in the stream folder");
}

/* 5b: a move to another folder, then a new file of the old name */
static void case_move(void)
{
	char a[512], b[512], buf[64];
	int fd;

	put("D/m", "m-data");
	sset("D/m", "s", "mu");
	commit("D/m");
	fd = sopen("D/m/s");
	check(fd >= 0 && !strcmp(fdread(fd, buf, sizeof(buf)), "mu"),
	      "5b: open the stream of D/m");
	check(rename(pth(a, sizeof(a), work, "D/m"), pth(b, sizeof(b), work, "E/m")) == 0,
	      "5b: move: %s", strerror(errno));
	commit("E/m");
	drop();
	if (fd >= 0) {
		fdread(fd, buf, sizeof(buf));
		check(!strcmp(buf, "mu") || (!buf[0] && errno == ENOENT),
		      "5b: the open stream file after the move: \"%s\" (%s)", buf,
		      strerror(errno));
	}
	check(!strcmp(sread("E/m/s", buf, sizeof(buf)), "mu"),
	      "5b: E/m/s: \"%s\" (%s)", buf, strerror(errno));
	check(sgone("D/m"), "5b: D/m still in the stream folder");
	put("D/m", "other-data");
	sset("D/m", "s", "other");
	commit("D/m");
	drop();
	if (fd >= 0) {
		fdread(fd, buf, sizeof(buf));
		check(strcmp(buf, "other") != 0,
		      "5b: the open stream file reads the new D/m's stream");
		close(fd);
	}
	check(!strcmp(sread("D/m/s", buf, sizeof(buf)), "other"),
	      "5b: new D/m/s: \"%s\" (%s)", buf, strerror(errno));
}

/* 5c: a second name, then the first name unlinked (3.7, 3.14) */
static void case_link(void)
{
	char a[512], b[512], buf[64];
	int fd;

	if (!links_ok)
		return;
	put("D/l", "l-data");
	sset("D/l", "s", "lambda");
	commit("D/l");
	fd = sopen("D/l/s");
	check(fd >= 0 && !strcmp(fdread(fd, buf, sizeof(buf)), "lambda"),
	      "5c: open the stream of D/l");
	check(link(pth(a, sizeof(a), work, "D/l"), pth(b, sizeof(b), work, "D/l2")) == 0,
	      "5c: link: %s", strerror(errno));
	commit("D/l");
	drop();
	if (fd >= 0)
		check(!strcmp(fdread(fd, buf, sizeof(buf)), "lambda"),
		      "5c: the open stream file after the link: \"%s\" (%s)",
		      buf, strerror(errno));
	check(!strcmp(sread("D/l/s", buf, sizeof(buf)), "lambda") &&
	      !strcmp(sread("D/l2/s", buf, sizeof(buf)), "lambda"),
	      "5c: both names' streams: \"%s\" (%s)", buf, strerror(errno));
	check(unlink(pth(a, sizeof(a), work, "D/l")) == 0, "5c: unlink: %s",
	      strerror(errno));
	commit("D/l2");
	drop();
	if (fd >= 0) {
		check(!strcmp(fdread(fd, buf, sizeof(buf)), "lambda"),
		      "5c: the open stream file after the unlink of one name: \"%s\" (%s)",
		      buf, strerror(errno));
		close(fd);
	}
	check(sgone("D/l"), "5c: D/l still in the stream folder");
	check(!strcmp(sread("D/l2/s", buf, sizeof(buf)), "lambda"),
	      "5c: D/l2/s: \"%s\" (%s)", buf, strerror(errno));
}

/* 5d: the owner deleted, a new file of its name */
static void case_delete(void)
{
	char a[512], buf[64];
	int fd;

	put("D/g", "g-data");
	sset("D/g", "s", "gee");
	commit("D/g");
	fd = sopen("D/g/s");
	check(fd >= 0 && !strcmp(fdread(fd, buf, sizeof(buf)), "gee"),
	      "5d: open the stream of D/g");
	check(unlink(pth(a, sizeof(a), work, "D/g")) == 0, "5d: unlink: %s",
	      strerror(errno));
	put("D/g", "new-data");
	sset("D/g", "s", "new");
	commit("D/g");
	drop();
	if (fd >= 0) {
		fdread(fd, buf, sizeof(buf));
		check(strcmp(buf, "new") != 0,
		      "5d: the open stream file reads the new D/g's stream");
		close(fd);
	}
	check(!strcmp(sread("D/g/s", buf, sizeof(buf)), "new"),
	      "5d: new D/g/s: \"%s\" (%s)", buf, strerror(errno));
}

/* 5e: a folder of the stream folder after its directory was renamed */
static void case_dir(void)
{
	char a[512], b[512], buf[64];
	int dfd, fd;

	pth(a, sizeof(a), work, "D/sub");
	check(mkdir(a, 0755) == 0, "5e: mkdir: %s", strerror(errno));
	put("D/sub/x", "x-data");
	sset("D/sub/x", "s", "xi");
	commit("D/sub/x");
	dfd = open(pth(b, sizeof(b), sf, "D/sub"), O_RDONLY | O_DIRECTORY);
	check(dfd >= 0, "5e: open the mirror of D/sub: %s", strerror(errno));
	check(rename(a, pth(b, sizeof(b), work, "D/sub2")) == 0, "5e: rename: %s",
	      strerror(errno));
	commit("D/sub2/x");
	drop();
	if (dfd >= 0) {
		fd = openat(dfd, "x/s", O_RDONLY);
		check(fd >= 0 && !strcmp(fdread(fd, buf, sizeof(buf)), "xi"),
		      "5e: x/s through the open mirror: %s",
		      fd < 0 ? strerror(errno) : buf);
		if (fd >= 0)
			close(fd);
		close(dfd);
	}
	check(!strcmp(sread("D/sub2/x/s", buf, sizeof(buf)), "xi"),
	      "5e: D/sub2/x/s: \"%s\" (%s)", buf, strerror(errno));
	check(sgone("D/sub"), "5e: D/sub still in the stream folder");
}

static int setup(void)
{
	char p[512], q[512];
	int ok;

	snprintf(work, sizeof(work), "%s/sv%d", mnt, round_drop);
	snprintf(sf, sizeof(sf), "%s/%s/sv%d", mnt, SDIR, round_drop);
	ok = mkdir(work, 0755) == 0 &&
	     mkdir(pth(p, sizeof(p), work, "D"), 0755) == 0 &&
	     mkdir(pth(p, sizeof(p), work, "E"), 0755) == 0 &&
	     put("D/a0", "") == 0 && sset("D/a0", "s", "zero") == 0;
	if (!ok) {
		printf("stale-views: cannot make %s: %s\n", work, strerror(errno));
		return -1;
	}
	/* 3.4 refuses hard links (EPERM) */
	links_ok = !link(pth(p, sizeof(p), work, "D/a0"),
			 pth(q, sizeof(q), work, "D/a0l"));
	if (links_ok)
		unlink(q);
	commit("D/a0");
	return 0;
}

int main(int argc, char **argv)
{
	int secs, rsecs;

	if (argc != 3) {
		fprintf(stderr, "usage: stale-views MOUNT SECONDS\n");
		return 1;
	}
	mnt = argv[1];
	secs = atoi(argv[2]);
	rsecs = secs / 4;
	if (rsecs < 1)
		rsecs = 1;
	setvbuf(stdout, NULL, _IOLBF, 0);
	wsl_mnt = mounted_wsl(mnt);
	for (round_drop = 0; round_drop < 2; round_drop++) {
		if (wsl_mnt) {
			snprintf(work, sizeof(work), "%s/sv%d", mnt, round_drop);
			if (mkdir(work, 0755)) {
				printf("stale-views: cannot make %s: %s\n", work,
				       strerror(errno));
				return 1;
			}
			printf("stale-views: round %d (-o wsl: case 7 alone)\n",
			       round_drop);
			case_owner(rsecs);
			continue;
		}
		if (setup())
			return 1;
		printf("stale-views: round %d (%s), hard links %s\n", round_drop,
		       round_drop ? "caches dropped" : "caches kept",
		       links_ok ? "on" : "refused (3.4)");
		case_mirror();
		case_xattr();
		case_rename();
		case_move();
		case_link();
		case_delete();
		case_dir();
		case_race(rsecs);
		case_markers(rsecs);
		case_owner(rsecs);
		case_killed(rsecs);
	}
	printf("stale-views: %d checks, %d failed\n", checks, failed);
	return 0;
}
