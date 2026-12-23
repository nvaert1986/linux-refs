/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_kernel.h - kernel-only parts of the shim.
 */
#ifndef REFS_KERNEL_H
#define REFS_KERNEL_H

#include "refs_shim.h"

struct block_device;

int refs_bdev_create(struct block_device *bdev, struct refs_dev **out);
int refs_view_open(const char *path, struct refs_dev **out);
struct block_device *refs_view_bdev(struct refs_dev *dev);

struct refs_pcache_ops;
/* The kernel's verified-page cache (refs_kpcache.c, spec 012 T007) */
extern const struct refs_pcache_ops refs_kpcache_ops;

#endif /* REFS_KERNEL_H */
