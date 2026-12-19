/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wrp.h - the reparse writer's buffers and rows (spec 051 parts B
 * and C): the buffer checker, the 0xC0 rows, the LX and special-file
 * buffers and the symlink form of owner decision O-1. The record side is
 * refs_wns.c.
 */
#ifndef REFS_WRP_H
#define REFS_WRP_H

#include "refs_env.h"

struct refs_vbr;
struct refs_row;

/* The largest buffer Windows accepts (F-WR-074, F-WR-128 item 5, V) */
#define REFS_WRP_MAX		16384
#define REFS_WRP_HDR		8	/* u32 tag, u16 data length, u16 0 */
#define REFS_WRP_GUID		16	/* non-Microsoft tags (F-REC-088) */
#define REFS_WRP_AF_UNIX_LEN	24	/* Windows' AF_UNIX form (F-REC-090) */
#define REFS_WRP_VAL_HDR	0x0C	/* F-REC-043 */

/* WSL's tags (F-FEAT-058, F-REC-090, V as stored) */
#define REFS_TAG_LX_SYMLINK	0xA000001DU
#define REFS_TAG_LX_FIFO	0x80000024U
#define REFS_TAG_LX_CHR		0x80000025U
#define REFS_TAG_LX_BLK		0x80000026U
/* Deduplication (F-WR-081): the data is in the chunk store */
#define REFS_TAG_DEDUP		0x80000013U

/* LX_SYMLINK: u32 version 2, then the target (F-FEAT-058) */
#define REFS_WRP_LX_VERSION	2
#define REFS_WRP_LX_TARGET_MAX	(REFS_WRP_MAX - REFS_WRP_HDR - 4)

int refs_wrp_check(const u8 *buf, u32 len, u32 *tag);
u32 refs_wrp_rows_buf(const struct refs_vbr *v, bool simple, u32 len,
		      u32 *rows);
int refs_wrp_rows(const struct refs_vbr *v, bool simple, const u8 *buf,
		  u32 len, struct refs_row *rows, u32 max, u32 *n, u8 *out,
		  u32 outlen);
int refs_wrp_build_special(u32 tag, u8 *out, u32 max, u32 *olen);
int refs_wrp_build_lx_link(const u8 *target, u32 len, u8 *out, u32 max,
			   u32 *olen);
u32 refs_wrp_link_form(const u8 *target, u32 len);
int refs_wrp_build_win_link(const u8 *target, u32 len, u8 *out, u32 max,
			    u32 *olen);

#endif /* REFS_WRP_H */
