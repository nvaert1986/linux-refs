/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_dev_inuse.h - is a block device or an image file in use (mounted,
 * held by another device, or backing a loop device that is): the checks
 * mkfs.refs (spec 040 FR-003) and refs-upgrade (spec 043 FR-008) make
 * before they open a target for writing. Userspace only.
 */
#ifndef REFS_DEV_INUSE_H
#define REFS_DEV_INUSE_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/stat.h>

/* The largest mount table read whole (a larger one refuses) */
#define REFS_INUSE_MTAB_MAX	(1024U * 1024U)

/**
 * struct refs_inuse_env - where the checks look (tests point them elsewhere)
 * @mountinfo: the mount table, default /proc/self/mountinfo
 * @sys_dev_block: default /sys/dev/block
 * @sys_block: default /sys/block (loop devices backing an image file)
 */
struct refs_inuse_env {
	const char *mountinfo;
	const char *sys_dev_block;
	const char *sys_block;
};

bool refs_inuse_mountinfo_has(const char *text, unsigned int major,
			      unsigned int minor);
int refs_inuse_check(const struct refs_inuse_env *env, const struct stat *st,
		     char *why, size_t whylen);

bool refs_inuse_same_disk(dev_t a, dev_t b);

#endif /* REFS_DEV_INUSE_H */
