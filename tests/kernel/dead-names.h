/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * dead-names.h: a folder or file that is gone, still held by a program (an
 * open folder, a current folder, an O_PATH descriptor), while its name is
 * given to another one. What is done through the old one must not reach the
 * new one, and must not show it. The init runs the steps on the driver
 * (case_checks()), refs-fuse-rw-test.sh on refs-fuse, with
 * -x c -DDEAD_NAMES_MAIN: MOUNTPOINT over|none.
 *
 * The writer addresses an entry by its folder and name, so an inode that keeps
 * the name after the entry went addresses whatever has the name next.
 */
#ifndef DEAD_NAMES_H
#define DEAD_NAMES_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE	/* O_PATH, syncfs() */
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static char dn_top[64], dn_why[192];

static const char *dn_path(const char *name)
{
	static char buf[4][160];
	static int k;

	k = (k + 1) % 4;
	snprintf(buf[k], sizeof(buf[k]), "%s/dn/%s", dn_top, name);
	return buf[k];
}

/* the first thing that went wrong in a step is kept */
static bool dn_fail(const char *what, const char *name, int err)
{
	if (!dn_why[0])
		snprintf(dn_why, sizeof(dn_why), "%s %s: %s", what, name,
			 err ? strerror(err) : "succeeded or other content");
	return false;
}

static bool dn_do(const char *what, const char *name, int ret)
{
	return !ret || dn_fail(what, name, errno);
}

static bool dn_put(const char *name, const char *text)
{
	int fd = open(dn_path(name), O_CREAT | O_EXCL | O_WRONLY, 0644);
	ssize_t len = strlen(text);
	bool ok;

	if (fd < 0)
		return dn_fail("create", name, errno);
	ok = write(fd, text, len) == len;
	return (!close(fd) && ok) || dn_fail("write", name, errno);
}

static bool dn_mkdir(const char *name)
{
	return dn_do("mkdir", name, mkdir(dn_path(name), 0755));
}

static bool dn_mv(const char *from, const char *to)
{
	return dn_do("rename", from, rename(dn_path(from), dn_path(to)));
}

/* a time of the live one that nothing below sets, and its own stream */
#define DN_LIVE	1500000000
#define DN_DEAD	1000000000

static bool dn_time(const char *path, time_t s)
{
	struct timespec ts[2] = { { .tv_sec = s }, { .tv_sec = s } };

	return !utimensat(AT_FDCWD, path, ts, 0);
}

static bool dn_live(const char *name)
{
	setxattr(dn_path(name), "user.live", "l", 1, 0); /* not on 1.1 */
	return dn_time(dn_path(name), DN_LIVE) ||
	       dn_fail("utimensat", name, errno);
}

/* The live one is as dn_live() and the step left it */
static bool dn_live_is(const char *name, const char *in, mode_t mode)
{
	struct stat st;
	char b[8];

	if (stat(dn_path(name), &st))
		return dn_fail("stat", name, errno);
	if (st.st_mtime != DN_LIVE)
		return dn_fail("time of the new", name, 0);
	if ((st.st_mode & 07777) != mode)
		return dn_fail("mode of the new", name, 0);
	if (getxattr(dn_path(name), "user.dead", b, sizeof(b)) >= 0)
		return dn_fail("stream on the new", name, 0);
	return !in || dn_do("stat", in, stat(dn_path(in), &st));
}

/*
 * What a program may still do through descriptor @fd of the one that is gone;
 * the calls may fail, but @name, the new one, stays as it is, and nothing of
 * it shows. @old: the stat of before
 */
static bool dn_use(int fd, const struct stat *old, const char *name,
		   const char *in, bool dir)
{
	char self[48], b[8];
	struct stat st, live;
	int f;

	if (stat(dn_path(name), &live))
		return dn_fail("stat", name, errno);
	snprintf(self, sizeof(self), "/proc/self/fd/%d", fd);
	if (!dir) {
		/* reopened: what it held before, or an error */
		f = open(self, O_RDONLY);
		if (f >= 0 && read(f, b, 3) > 0 && !memcmp(b, "new", 3)) {
			close(f);
			return dn_fail("data of the new through the old", name, 0);
		}
		if (f >= 0)
			close(f);
	}
	/* refs-fuse may answer that it is gone */
	if (!fstat(fd, &st) &&
	    (st.st_ino != old->st_ino || st.st_mtime == DN_LIVE))
		return dn_fail("fstat shows the new", name, 0);
	if (getxattr(self, "user.live", b, sizeof(b)) >= 0)
		return dn_fail("stream of the new through the old", name, 0);
	if (dir) {
		DIR *d;

		if (!fchdir(fd)) {
			f = open("made", O_CREAT | O_WRONLY, 0644);
			if (f >= 0)
				close(f);
			if (chdir("/"))
				return dn_fail("chdir", "/", errno);
			if (f >= 0)
				return dn_fail("create in the old", name, 0);
		}
		f = openat(fd, "made", O_CREAT | O_WRONLY, 0644);
		if (f >= 0) {
			close(f);
			return dn_fail("create in the old", name, 0);
		}
		if (!mkdirat(fd, "made", 0755))
			return dn_fail("mkdir in the old", name, 0);
		d = opendir(self);
		if (d) {
			struct dirent *de;

			while ((de = readdir(d)))
				if (de->d_name[0] != '.')
					break;
			closedir(d);
			if (de)
				return dn_fail("listing of the old", name, 0);
		}
	}
	dn_time(self, DN_DEAD);
	setxattr(self, "user.dead", "d", 1, 0);
	/* the read-only attribute of a file */
	chmod(self, dir ? 0700 : 0444);
	return dn_live_is(name, in, live.st_mode & 07777);
}

/* At once, in the open transaction, and again when it is on the volume */
static bool dn_check(int fd, const struct stat *old, const char *name,
		     const char *in, bool dir)
{
	int top = open(dn_top, O_RDONLY | O_DIRECTORY);
	bool ok = top >= 0 && dn_use(fd, old, name, in, dir) &&
		  dn_do("syncfs", name, syncfs(top)) &&
		  dn_use(fd, old, name, in, dir) &&
		  dn_do("syncfs", name, syncfs(top)) &&
		  dn_live_is(name, in, dir ? 0755 : 0644);

	if (top >= 0)
		close(top);
	return ok;
}

/* The data of the old one, not yet written when it went, are not in it */
static bool dn_new(const char *name)
{
	int fd = open(dn_path(name), O_RDONLY);
	char b[8];
	bool ok;

	if (fd < 0)
		return dn_fail("open", name, errno);
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	ok = read(fd, b, sizeof(b)) == 3 && !memcmp(b, "new", 3);
	close(fd);
	return ok || dn_fail("data of the new", name, 0);
}

/* The old one held, with a time of its own */
static int dn_hold(const char *name, bool dir, struct stat *st)
{
	int fd = open(dn_path(name), dir ? O_RDONLY | O_DIRECTORY : O_PATH);

	if (fd < 0 || fstat(fd, st)) {
		dn_fail("open", name, errno);
		if (fd >= 0)
			close(fd);
		return -1;
	}
	return fd;
}

static bool dn_over;	/* a folder over an empty one is supported */

enum dn_how { DN_OVER, DN_MOVE_OVER, DN_AGAIN, DN_RENAME_TO };

/*
 * @name goes and comes back: another one renamed or moved over it, or
 * deleted and made again, or deleted and another one renamed to it
 */
static bool dn_step(const char *name, enum dn_how how, bool dir)
{
	char other[32], in[32], oin[40];
	const char *want = dir ? in : NULL;
	struct stat old;
	bool ok;
	int fd;

	snprintf(other, sizeof(other), how == DN_MOVE_OVER ? "sub/o-%s" : "o-%s",
		 name);
	snprintf(in, sizeof(in), "%s/in", name);
	snprintf(oin, sizeof(oin), "%s/in", other);
	if (dir ? !dn_mkdir(name) : !dn_put(name, "old"))
		return false;
	if (how != DN_AGAIN &&
	    (dir ? !dn_mkdir(other) || !dn_put(oin, "in") :
		   !dn_put(other, "new")))
		return false;
	if (dir && !dn_over && (how == DN_OVER || how == DN_MOVE_OVER))
		return (rename(dn_path(other), dn_path(name)) &&
			errno == EOPNOTSUPP) ||
		       dn_fail("rename over a folder", name, 0);
	fd = dn_hold(name, dir, &old);
	if (fd < 0)
		return false;
	ok = true;
	if (how == DN_AGAIN || how == DN_RENAME_TO)
		ok = dn_do("delete", name, dir ? rmdir(dn_path(name)) :
						 unlink(dn_path(name)));
	if (ok && how == DN_AGAIN)
		ok = dir ? dn_mkdir(name) && dn_put(in, "in") :
			   dn_put(name, "new");
	else if (ok)
		ok = dn_mv(other, name);
	ok = ok && dn_live(name) && dn_check(fd, &old, name, want, dir) &&
	     (dir || dn_new(name));
	close(fd);
	return ok;
}

/*
 * A held folder and another renamed over its name in another case: where a
 * folder takes the place of an empty one the listing shows the name as given
 * (F-WR-144), else both stay
 */
static bool dn_case(void)
{
	struct stat st;
	bool ok;
	int fd;

	if (!dn_mkdir("c1") || !dn_mkdir("c2") || !dn_put("c2/in", "in"))
		return false;
	fd = dn_hold("c1", true, &st);
	if (fd < 0)
		return false;
	if (dn_over) {
		ok = dn_live("c2") && dn_mv("c2", "C1") &&
		     dn_use(fd, &st, "C1", "c1/in", true) &&
		     (access(dn_path("c2"), F_OK) ||
		      dn_fail("still there", "c2", 0));
		close(fd);
		return ok;
	}
	ok = (rename(dn_path("c2"), dn_path("C1")) && errno == EOPNOTSUPP) ||
	     dn_fail("rename over a folder", "C1", 0);
	ok = ok && dn_do("stat", "c1", stat(dn_path("c1"), &st)) &&
	     dn_do("stat", "c2/in", stat(dn_path("c2/in"), &st));
	close(fd);
	return ok;
}

/* @text at the start of @name, read from the volume */
static bool dn_is(const char *name, const char *text)
{
	int fd = open(dn_path(name), O_RDONLY);
	ssize_t len = strlen(text);
	char b[16];
	bool ok;

	if (fd < 0)
		return dn_fail("open", name, errno);
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	ok = read(fd, b, sizeof(b)) == len && !memcmp(b, text, len);
	close(fd);
	return ok || dn_fail("data of", name, 0);
}

/*
 * A file with three names, held through one that is deleted and given to a new
 * file; then the name it was made by goes. It has to be found by the third,
 * never by the name that is another file's now.
 */
static bool dn_linked(void)
{
	bool ok;
	int fd, top;

	if (!dn_put("l-made", "old"))
		return false;
	/* no hard links on this version: nothing to test */
	if (link(dn_path("l-made"), dn_path("l-left")))
		return errno == EOPNOTSUPP || errno == EPERM ||
		       dn_fail("link", "l-left", errno);
	if (!dn_do("link", "l-held",
		   link(dn_path("l-made"), dn_path("l-held"))))
		return false;
	fd = open(dn_path("l-held"), O_RDWR);
	if (fd < 0)
		return dn_fail("open", "l-held", errno);
	ok = dn_do("delete", "l-held", unlink(dn_path("l-held")));
	/* refs-fuse keeps the name until the last close: no new file, no mix-up */
	top = ok ? open(dn_path("l-held"), O_CREAT | O_EXCL | O_WRONLY, 0644) : -1;
	if (ok && top < 0 && errno == EBUSY) {
		close(fd);
		return dn_is("l-left", "old");
	}
	if (top >= 0) {
		close(top);
		ok = dn_do("delete", "l-held", unlink(dn_path("l-held")));
	}
	ok = ok && dn_put("l-held", "new") &&
	     dn_do("delete", "l-made", unlink(dn_path("l-made")));
	/* the new one is on the volume: its own data do not hide a stray write */
	top = open(dn_top, O_RDONLY | O_DIRECTORY);
	ok = ok && dn_do("syncfs", "l-held", top < 0 ? -1 : syncfs(top));
	if (top >= 0)
		close(top);
	if (ok && pwrite(fd, "mine", 4, 0) != 4)
		ok = dn_fail("write through the held", "l-held", errno);
	ok = ok && dn_do("fsync", "l-held", fsync(fd));
	close(fd);
	return ok && dn_is("l-held", "new") && dn_is("l-left", "mine");
}

/*
 * The steps, each reported through @res; @over: the volume takes a folder over
 * an empty one (1.1 and 1.2), else that is refused with EOPNOTSUPP
 */
static void dead_names(const char *mnt, bool over,
		       void (*res)(const char *step, bool ok, const char *why))
{
#define DN(step, cond) \
	(dn_why[0] = 0, res(step, cond, dn_why))
	snprintf(dn_top, sizeof(dn_top), "%s", mnt);
	dn_over = over;
	DN("folders", dn_mkdir("") && dn_mkdir("sub"));
	DN("a folder over one given in another case", dn_case());
	DN("a held folder replaced by a rename", dn_step("d1", DN_OVER, true));
	DN("a held folder replaced by a move",
	   dn_step("d2", DN_MOVE_OVER, true));
	DN("a held folder removed and made again",
	   dn_step("d3", DN_AGAIN, true));
	DN("a held folder removed, another renamed to it",
	   dn_step("d4", DN_RENAME_TO, true));
	DN("a held file replaced by a rename", dn_step("f1", DN_OVER, false));
	DN("a held file replaced by a move",
	   dn_step("f2", DN_MOVE_OVER, false));
	DN("a held file deleted and made again",
	   dn_step("f3", DN_AGAIN, false));
	DN("a held file deleted, another renamed to it",
	   dn_step("f4", DN_RENAME_TO, false));
	DN("a held name of a linked file deleted and made again", dn_linked());
#undef DN
}

#ifdef DEAD_NAMES_MAIN
static int dn_bad;

static void dn_print(const char *step, bool ok, const char *why)
{
	if (!ok)
		printf("%s: %s\n", step, why);
	dn_bad += !ok;
}

int main(int argc, char **argv)
{
	if (argc != 3)
		return 2;
	dead_names(argv[1], !strcmp(argv[2], "over"), dn_print);
	return !!dn_bad;
}
#endif
#endif
