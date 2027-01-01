// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_dev_inuse.c - is a target in use (moved from refs_mkfs_dev.c, spec
 * 043 T006, unchanged in what it decides): a block device is busy when
 * /proc/self/mountinfo names it or one of its partitions, or when its
 * sysfs holders directory is not empty; an image file is busy when a loop
 * device that backs it is. The mount table is read whole up to
 * REFS_INUSE_MTAB_MAX (a larger one refuses: a cut table is no proof that
 * nothing is mounted). Userspace only.
 */
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "refs_dev_inuse.h"

/**
 * refs_inuse_mountinfo_has() - is a device number in a mount table
 * @text: /proc/self/mountinfo text
 * @major: the device's major number
 * @minor: its minor number
 *
 * The third field of every line is MAJOR:MINOR.
 *
 * Return: true when a mount uses it.
 */
bool refs_inuse_mountinfo_has(const char *text, unsigned int major,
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
static bool dev_busy(const struct refs_inuse_env *env, const char *mtab,
		     unsigned int major, unsigned int minor, char *why,
		     size_t whylen)
{
	char path[PATH_MAX];
	DIR *d;
	struct dirent *e;

	if (refs_inuse_mountinfo_has(mtab, major, minor)) {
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
			if (refs_inuse_mountinfo_has(mtab, pj, pn)) {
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
static bool file_busy(const struct refs_inuse_env *env, const char *mtab,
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

/**
 * refs_inuse_check() - is the target of @st in use
 * @env: where to look; NULL or NULL members for the system's own files
 * @st: stat() of the target (a block device or a regular file)
 * @why: gets what uses it
 * @whylen: room in @why
 *
 * Return: 1 when it is in use (@why set), 0 when not, -EIO when the mount
 * table cannot be read whole.
 */
int refs_inuse_check(const struct refs_inuse_env *env, const struct stat *st,
		     char *why, size_t whylen)
{
	struct refs_inuse_env def = {
		.mountinfo = "/proc/self/mountinfo",
		.sys_dev_block = "/sys/dev/block",
		.sys_block = "/sys/block",
	};
	char *mtab;
	bool busy;

	if (env) {
		if (env->mountinfo)
			def.mountinfo = env->mountinfo;
		if (env->sys_dev_block)
			def.sys_dev_block = env->sys_dev_block;
		if (env->sys_block)
			def.sys_block = env->sys_block;
	}
	if (whylen)
		why[0] = 0;
	mtab = read_text(def.mountinfo, REFS_INUSE_MTAB_MAX);
	if (!mtab)
		return -EIO;
	if (S_ISBLK(st->st_mode))
		busy = dev_busy(&def, mtab, major(st->st_rdev),
				minor(st->st_rdev), why, whylen);
	else
		busy = file_busy(&def, mtab, st, why, whylen);
	free(mtab);
	return busy ? 1 : 0;
}

/* The disk a block device is on: its own sysfs folder, or its partition's */
static bool disk_of(dev_t dev, char *out)
{
	char path[PATH_MAX], part[PATH_MAX + 16];
	char *slash;

	snprintf(path, sizeof(path), "/sys/dev/block/%u:%u", major(dev),
		 minor(dev));
	if (!realpath(path, out))
		return false;
	snprintf(part, sizeof(part), "%s/partition", out);
	slash = strrchr(out, '/');
	if (!access(part, F_OK) && slash)
		*slash = 0;
	return true;
}

/**
 * refs_inuse_same_disk() - are two block devices on the same disk
 * @a: one, a disk or a partition
 * @b: the other
 *
 * Disks behind a device mapper or RAID device are not looked up.
 *
 * Return: true when they are; false when not or when it cannot be told.
 */
bool refs_inuse_same_disk(dev_t a, dev_t b)
{
	char da[PATH_MAX], db[PATH_MAX];

	return disk_of(a, da) && disk_of(b, db) && !strcmp(da, db);
}
