/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * case-cached.h: names the kernel has cached in several spellings, then
 * unlinked, renamed or replaced through one of them, all in one mount. The
 * init runs the steps on the driver (case_checks()), refs-fuse-rw-test.sh on
 * refs-fuse, with -x c -DCASE_CACHED_MAIN: MOUNTPOINT.
 *
 * FUSE caches an entry per spelling, and an unlink reaches one of them:
 * "file.txt" stayed after "rm FILE.TXT", and "echo > file.txt" failed.
 */
#ifndef CASE_CACHED_H
#define CASE_CACHED_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char cc_top[64], cc_why[192];

static const char *cc_path(const char *name)
{
	static char buf[4][160];
	static int k;

	k = (k + 1) % 4;
	snprintf(buf[k], sizeof(buf[k]), "%s/cc/%s", cc_top, name);
	return buf[k];
}

/* the first thing that went wrong in a step is kept */
static bool cc_fail(const char *what, const char *name, int err)
{
	if (!cc_why[0])
		snprintf(cc_why, sizeof(cc_why), "%s %s: %s", what, name,
			 err ? strerror(err) : "succeeded or other content");
	return false;
}

/* @text into @name as a shell's ">" does it: no O_EXCL */
static bool cc_put(const char *name, const char *text)
{
	int fd = open(cc_path(name), O_CREAT | O_TRUNC | O_WRONLY, 0644);
	ssize_t len = strlen(text);
	bool ok;

	if (fd < 0)
		return cc_fail("create", name, errno);
	ok = write(fd, text, len) == len;
	return (!close(fd) && ok) || cc_fail("write", name, errno);
}

/* every one of the @names (space-separated) is found and reads @text */
static bool cc_is(const char *names, const char *text)
{
	char list[160], buf[32], *s, *n;
	struct stat st;
	ssize_t got;
	int fd;

	snprintf(list, sizeof(list), "%s", names);
	for (n = strtok_r(list, " ", &s); n; n = strtok_r(NULL, " ", &s)) {
		if (stat(cc_path(n), &st))
			return cc_fail("stat", n, errno);
		if (!text)
			continue;
		fd = open(cc_path(n), O_RDONLY);
		if (fd < 0)
			return cc_fail("open", n, errno);
		got = read(fd, buf, sizeof(buf));
		close(fd);
		if (got != (ssize_t)strlen(text) || memcmp(buf, text, got))
			return cc_fail("read", n, 0);
	}
	return true;
}

/* none of the @names is found, by stat or by open */
static bool cc_gone(const char *names)
{
	char list[160], *s, *n;
	struct stat st;
	int fd;

	snprintf(list, sizeof(list), "%s", names);
	for (n = strtok_r(list, " ", &s); n; n = strtok_r(NULL, " ", &s)) {
		if (!stat(cc_path(n), &st) || errno != ENOENT)
			return cc_fail("stat of the gone", n, 0);
		fd = open(cc_path(n), O_RDONLY);
		if (fd >= 0)
			close(fd);
		if (fd >= 0 || errno != ENOENT)
			return cc_fail("open of the gone", n, 0);
	}
	return true;
}

/* a listing of the folder has @name in just this spelling */
static bool cc_listed(const char *name)
{
	DIR *dir = opendir(cc_path(""));
	struct dirent *de;
	bool found = false;

	while (dir && !found && (de = readdir(dir)))
		found = !strcmp(de->d_name, name);
	if (dir)
		closedir(dir);
	return found || cc_fail("not listed in this case", name, 0);
}

/* drops the cached names (NULL: nothing keeps them) */
static void (*cc_drop)(void);

/* the next lookup of each name asks the driver */
static bool cc_cold(void)
{
	if (cc_drop)
		cc_drop();
	return true;
}

/* a rename over @to is refused, and both files are as they were */
static bool cc_no_mv(const char *from, const char *to)
{
	if (!rename(cc_path(from), cc_path(to)))
		return cc_fail("rename over another spelling", to, 0);
	return errno == EOPNOTSUPP || cc_fail("rename over", to, errno);
}

static bool cc_do(const char *what, const char *name, int ret)
{
	return !ret || cc_fail(what, name, errno);
}

static bool cc_mv(const char *from, const char *to)
{
	return cc_do("rename", from, rename(cc_path(from), cc_path(to)));
}

static bool cc_rm(const char *name)
{
	return cc_do("unlink", name, unlink(cc_path(name)));
}

static bool cc_mkdir(const char *name)
{
	return cc_do("mkdir", name, mkdir(cc_path(name), 0755));
}

static bool cc_rmdir(const char *name)
{
	return cc_do("rmdir", name, rmdir(cc_path(name)));
}

/*
 * The steps, each reported through @res; @links: hard links are supported;
 * @drop: makes the kernel forget the names it cached, or NULL
 */
static void case_cached(const char *mnt, bool links, void (*drop)(void),
			void (*res)(const char *step, bool ok, const char *why))
{
#define CC(step, cond) \
	(cc_why[0] = 0, res(step, cond, cc_why))
	snprintf(cc_top, sizeof(cc_top), "%s", mnt);
	cc_drop = drop;
	CC("folder", cc_mkdir(""));
	CC("unlink",
	   cc_put("file.txt", "one") &&
	   cc_is("file.txt File.txt FILE.TXT", "one") &&
	   cc_rm("FILE.TXT") && cc_gone("file.txt File.txt FILE.TXT"));
	CC("made again after the unlink",
	   cc_put("File.txt", "two") &&
	   cc_is("file.txt File.txt FILE.TXT", "two") &&
	   cc_rm("FILE.txt") && cc_put("file.txt", "three") &&
	   cc_is("File.txt file.txt", "three"));
	CC("rename",
	   cc_put("a.txt", "one") && cc_is("a.txt A.txt A.TXT", "one") &&
	   cc_mv("A.TXT", "b.txt") && cc_gone("a.txt A.txt A.TXT") &&
	   cc_is("b.txt B.TXT", "one"));
	CC("old name made again after the rename",
	   cc_put("A.txt", "two") && cc_is("a.txt A.TXT", "two") &&
	   cc_is("B.txt b.txt", "one"));
	/*
	 * The core replaces a target under its stored name only (the name
	 * Windows keeps else is not known). The answer must not depend on
	 * the spelling the kernel has cached: not on the stored one, ...
	 */
	CC("rename over a file in another case",
	   cc_put("from.txt", "new") && cc_put("to.txt", "old") &&
	   cc_is("from.txt From.txt", "new") && cc_is("to.txt TO.TXT", "old") &&
	   cc_no_mv("from.txt", "To.txt") &&
	   cc_is("from.txt From.txt", "new") && cc_is("to.txt TO.TXT", "old"));
	CC("rename over a file in another case, nothing cached",
	   cc_cold() && cc_no_mv("from.txt", "To.txt") &&
	   cc_is("from.txt From.txt", "new") && cc_is("to.txt TO.TXT", "old"));
	/* ... and not on another one, when the stored one is asked for */
	CC("rename over a file cached in another case",
	   cc_put("from1.txt", "1st") && cc_cold() && cc_is("TO.TXT", "old") &&
	   cc_mv("from1.txt", "to.txt") && cc_gone("from1.txt") &&
	   cc_is("to.txt TO.TXT", "1st") && cc_listed("to.txt"));
	/* another file under every name of the target */
	CC("rename over a file",
	   cc_put("from2.txt", "2nd") && cc_is("from2.txt From2.txt", "2nd") &&
	   cc_mv("FROM2.TXT", "to.txt") && cc_gone("from2.txt From2.txt") &&
	   cc_is("to.txt TO.TXT To.txt", "2nd"));
	CC("rename over a file, then unlink",
	   cc_rm("To.txt") && cc_gone("To.txt TO.TXT to.txt"));
	CC("folder renamed",
	   cc_mkdir("dir") && cc_put("dir/in.txt", "in") &&
	   cc_is("dir/in.txt Dir/in.txt DIR/IN.TXT", "in") &&
	   cc_mv("DIR", "moved") &&
	   cc_gone("dir Dir dir/in.txt Dir/in.txt DIR/IN.TXT") &&
	   cc_is("moved/in.txt MOVED/In.txt", "in") &&
	   cc_mkdir("Dir") && cc_gone("dir/in.txt DIR/IN.TXT"));
	CC("folder removed",
	   cc_mkdir("rd") && cc_put("rd/in.txt", "in") &&
	   cc_is("rd/in.txt RD/in.txt", "in") && cc_rm("Rd/In.txt") &&
	   cc_gone("rd/in.txt RD/in.txt") && cc_rmdir("RD") &&
	   cc_gone("rd Rd RD rd/in.txt") && cc_put("rd", "file") &&
	   cc_is("Rd rd", "file"));
	CC("moved to another folder",
	   cc_mkdir("m") && cc_put("m1.txt", "m") && cc_is("M1.txt m1.txt", "m") &&
	   cc_mv("M1.TXT", "M/m1.txt") && cc_gone("m1.txt M1.txt") &&
	   cc_is("m/M1.TXT m/m1.txt", "m"));
	/* names asked for before they exist */
	CC("missing, then made",
	   cc_gone("new.txt New.txt") && cc_put("NEW.txt", "n") &&
	   cc_is("new.txt New.txt NEW.txt", "n") && cc_gone("ren.txt Ren.txt") &&
	   cc_mv("new.txt", "REN.txt") && cc_is("ren.txt Ren.txt", "n") &&
	   cc_gone("new.txt New.txt NEW.txt"));
	/* the name made is the one given, not the one looked up before */
	CC("missing in one case, made in another",
	   cc_gone("s1.txt s2.txt s3") && cc_put("S1.txt", "s") &&
	   cc_listed("S1.txt") && cc_mv("S1.txt", "S2.TXT") &&
	   cc_listed("S2.TXT") && cc_mkdir("S3") && cc_listed("S3"));
	if (links) {
		CC("one of two hard links",
		   cc_put("l1.txt", "l") &&
		   cc_do("link", "l2.txt",
			 link(cc_path("L1.txt"), cc_path("l2.txt"))) &&
		   cc_is("l1.txt L1.txt l2.txt L2.txt", "l") &&
		   cc_rm("L1.TXT") && cc_gone("l1.txt L1.txt") &&
		   cc_is("l2.txt L2.txt", "l"));
		/* the file is written under the name that is left */
		CC("one of two hard links, cached in another case",
		   cc_put("k1.txt", "k") && cc_cold() && cc_is("K1.TXT", "k") &&
		   cc_do("link", "k2.txt",
			 link(cc_path("K1.TXT"), cc_path("k2.txt"))) &&
		   cc_rm("K1.TXT") && cc_put("k2.txt", "kk") && cc_cold() &&
		   cc_is("k2.txt K2.TXT", "kk") && cc_gone("k1.txt K1.TXT"));
	}
#undef CC
}

#ifdef CASE_CACHED_MAIN
static int cc_bad;

static void cc_print(const char *step, bool ok, const char *why)
{
	if (!ok)
		printf("%s: %s\n", step, why);
	cc_bad += !ok;
}

int main(int argc, char **argv)
{
	if (argc != 3)
		return 2;
	case_cached(argv[1], !strcmp(argv[2], "links"), NULL, cc_print);
	return !!cc_bad;
}
#endif
#endif
