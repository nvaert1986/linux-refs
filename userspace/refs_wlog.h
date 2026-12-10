/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wlog.h - the write log of the crash harness (spec 029 part F, T023).
 *
 * One file format, two producers: the NBD server tests/crash/logdev (the
 * kernel driver in a QEMU test VM) and the crashlog build of the userspace
 * device layer (B=build/crashlog, -DREFS_TEST_WRITE_LOG). The consumer is
 * tests/crash/replay.py. The log is test tooling: nothing in a release
 * build writes or reads it. The byte layout is in tests/crash/README.md.
 *
 * Plain C on <stdint.h> types only (no volume code), so logdev can build
 * with this one file.
 */
#ifndef REFS_WLOG_H
#define REFS_WLOG_H

#include "refs_env.h"

#define REFS_WLOG_VERSION	1
#define REFS_WLOG_HDR_LEN	32U
#define REFS_WLOG_REC_LEN	32U
/* the longest data (or marker text) of one record: 64 MiB */
#define REFS_WLOG_MAX_DATA	(64U << 20)

/* record types */
#define REFS_WLOG_WRITE		1
#define REFS_WLOG_FLUSH		2
#define REFS_WLOG_MARK		3

/* flags of a write record */
#define REFS_WLOG_FUA		0x01

struct refs_wlog;

int refs_wlog_open(const char *path, u64 image_size, u32 sector_size,
		   struct refs_wlog **out);
int refs_wlog_write(struct refs_wlog *l, u64 off, const void *buf, u32 len,
		    u8 flags);
int refs_wlog_flush(struct refs_wlog *l);
int refs_wlog_mark(struct refs_wlog *l, const char *text);
int refs_wlog_close(struct refs_wlog *l);
u32 refs_wlog_crc32(u32 crc, const void *buf, size_t len);

#endif /* REFS_WLOG_H */
