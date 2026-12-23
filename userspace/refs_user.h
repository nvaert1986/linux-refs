/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_user.h - userspace-only parts of the shim: file devices and test hooks.
 */
#ifndef REFS_USER_H
#define REFS_USER_H

#include <sys/types.h>

#include "refs_shim.h"

int refs_filedev_open(const char *path, struct refs_dev **out);
int refs_filedev_from_fd(int fd, struct refs_dev **out);
int refs_filedev_open_rw(const char *path, struct refs_dev **out);
int refs_filedev_rw_from_fd(int fd, struct refs_dev **out);
int refs_slicedev_create(struct refs_dev *base, u64 off, struct refs_dev **out);
int refs_slicedev_range(struct refs_dev *base, u64 off, u64 len,
			struct refs_dev **out);
int refs_slicedev_where(const struct refs_dev *dev, u64 *off, u64 *base_size);
struct stat;
int refs_viewdev_open(const char *path, struct stat *st,
		      struct refs_dev **out);

/**
 * refs_user_fail_alloc_after() - make refs_zalloc() fail (tests only)
 * @n: number of allocations that still succeed; a negative value disables
 *	the injected failure
 */
void refs_user_fail_alloc_after(int n);

/**
 * typedef refs_user_pwrite_fn - stand-in for pwrite() in tests
 * @fd: the file descriptor
 * @buf: the bytes
 * @len: how many
 * @off: file offset
 *
 * Returns what pwrite() returns: the bytes written (possibly fewer than
 * @len) or -1 with errno set.
 */
typedef ssize_t (*refs_user_pwrite_fn)(int fd, const void *buf, size_t len,
				       off_t off);
void refs_user_set_pwrite(refs_user_pwrite_fn fn);

/**
 * refs_user_set_log_quiet() - suppress log output (tests only)
 * @quiet: true to discard messages
 */
void refs_user_set_log_quiet(bool quiet);

struct refs_pcache_ops;
extern const struct refs_pcache_ops refs_user_pcache_ops;
void refs_user_set_pcache(u64 bytes);

typedef void (*refs_user_log_fn)(enum refs_log_level level, const char *line);
void refs_user_set_log_fn(refs_user_log_fn fn);

#endif /* REFS_USER_H */
