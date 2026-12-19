// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wrp.c - the reparse writer's buffers and rows (spec 051 FR-003 to
 * FR-005, FR-011 forms, FR-013 buffers).
 *
 * The rules, all V unless named:
 *  - a buffer is u32 tag, u16 data length, u16 reserved, then for a
 *    Microsoft tag (bit 31) the data, for any other tag a 16-byte GUID and
 *    then the data (F-REC-077, F-REC-088); at most 16,384 bytes in both
 *    forms (F-WR-074, F-WR-128 item 5: 16,385 refused with 4392);
 *  - Windows refuses a non-Microsoft tag in the Microsoft form (F-WR-128
 *    item 5, F-REC-090); symbolic links and mount points are refused here
 *    until gap R-2 states their path buffers, the deduplication tag
 *    always (ours, F-WR-081), tags 0 and 1 too (ours);
 *  - the length must equal 8 + data length (Microsoft form) or 24 + data
 *    length (GUID form), or be Windows' 24-byte AF_UNIX form (tag, 0, 0,
 *    16 zero bytes, F-REC-090), and the reserved u16 must be 0: the
 *    conservative form until gap R-4;
 *  - the 0xC0 value is the 12-byte header (u32 0, u32 the exact buffer
 *    length, u32 the body offset 0x0C; F-REC-043, F-REC-090; u32 0 at
 *    +0x00 as Windows builds every resident value, F-FEAT-054) and the
 *    buffer zero-padded to a multiple of 8 (F-REC-090); a value longer
 *    than one row holds is cut into parts by the chunk rule (F-WR-074:
 *    4,080 bytes at 4 KiB, only the first part with the header), each row
 *    key the 8-byte prefix (u32 total, u32 offset, F-REC-027) and the
 *    logical key: `C0 00 00 00 00 00` in records with simple keys,
 *    `01 00 00 80 C0 00 00 00` in the others (F-REC-077; the form follows
 *    the record's schema, F-REC-082);
 *  - LX_SYMLINK: u32 version 2, then the target in UTF-8 with no
 *    terminator; LX_FIFO, LX_CHR, LX_BLK: no data (F-FEAT-058, V as
 *    stored); AF_UNIX: Windows' 24-byte form (F-REC-090).
 *
 * Owner decision O-1 (2026-12-16): symlink(2) stores relative targets
 * that fit Windows' name rules as Windows symbolic links and every other
 * target as LX_SYMLINK (refs_wrp_link_form()). The Windows form is the
 * buffer `mklink` makes for a relative target (F-WR-134 R-2, V): the
 * print name first at offset 0, the substitute right after it, both the
 * target as typed (with `\` for `/`, F-REC-087), no NUL terminators,
 * flags 1 (relative), data length 12 + both names.
 */
#include "refs_le.h"
#include "refs_reparse.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wname.h"
#include "refs_wres.h"
#include "refs_wrp.h"

#define WRP_PREFIX	8	/* u32 total, u32 offset (F-REC-027) */
#define WRP_KEY_SIMPLE	6	/* C0 00 00 00 00 00 (F-REC-077) */
#define WRP_KEY_COMP	8	/* 01 00 00 80 C0 00 00 00 (F-REC-077) */

static u32 wrp_pad8(u32 len)
{
	return (len + 7) & ~7U;
}

/*
 * The buffer's shape only: header, reserved field, length; the tag
 * policy is refs_wrp_check()'s. The writer's own buffers (symlink(2),
 * mknod(2) through refs_wrp_build_*()) take this check alone, so a
 * Windows symbolic link it built is stored (FR-011).
 */
static int wrp_shape(const u8 *buf, u32 len, u32 *tag)
{
	u32 t, dlen, hdr = REFS_WRP_HDR, i;

	if (!buf || len < REFS_WRP_HDR)
		return -EINVAL;
	if (len > REFS_WRP_MAX)
		return -E2BIG;
	t = refs_le32(buf);
	dlen = refs_le16(buf + 4);
	if (t <= 1 || refs_le16(buf + 6))
		return -EINVAL;
	if (!(t & REFS_TAG_MICROSOFT))
		hdr += REFS_WRP_GUID;
	if (t == REFS_TAG_AF_UNIX && len == REFS_WRP_AF_UNIX_LEN && !dlen) {
		for (i = REFS_WRP_HDR; i < len; i++)
			if (buf[i])
				return -EINVAL;
	} else if (len != hdr + dlen) {
		return -EINVAL;
	}
	*tag = t;
	return 0;
}

/**
 * refs_wrp_check() - may this reparse buffer be stored (FR-004, FR-005)
 * @buf: the buffer as given
 * @len: its length
 * @tag: set to the tag when accepted; may be NULL
 *
 * Pure: reads @buf only.
 *
 * Return: 0; -E2BIG above 16,384 bytes; -EINVAL for any other refusal.
 */
int refs_wrp_check(const u8 *buf, u32 len, u32 *tag)
{
	u32 t;
	int ret = wrp_shape(buf, len, &t);

	if (ret)
		return ret;
	if (t == REFS_TAG_SYMLINK || t == REFS_TAG_JUNCTION ||
	    t == REFS_TAG_DEDUP)
		return -EINVAL;
	if (tag)
		*tag = t;
	return 0;
}

static u32 wrp_klen(bool simple)
{
	return simple ? WRP_KEY_SIMPLE : WRP_KEY_COMP;
}

/**
 * refs_wrp_rows_buf() - what refs_wrp_rows() needs
 * @v: geometry of the volume
 * @simple: the record has simple keys (refs_attr_simple_keys())
 * @len: the buffer length
 * @rows: set to the number of rows
 *
 * Return: the bytes of the output buffer.
 */
u32 refs_wrp_rows_buf(const struct refs_vbr *v, bool simple, u32 len,
		      u32 *rows)
{
	u32 klen = wrp_klen(simple);
	u32 part = refs_wres_part_len(v, klen);
	u32 vlen = REFS_WRP_VAL_HDR + wrp_pad8(len);
	u32 n = (vlen + part - 1) / part;

	*rows = n;
	return vlen + n * (WRP_PREFIX + klen);
}

/**
 * refs_wrp_rows() - the 0xC0 rows of a checked buffer (FR-003)
 * @v: geometry of the volume
 * @simple: the record has simple keys (refs_attr_simple_keys())
 * @buf: the buffer (refs_wrp_check() accepted it, or refs_wrp_build_*()
 *	built it)
 * @len: its length
 * @rows: gets the rows in key order (their prefixes give the offsets)
 * @max: room in @rows
 * @n: set to the rows
 * @out: storage for the value and the keys (refs_wrp_rows_buf())
 * @outlen: its size
 *
 * Only the buffer's shape is checked here, not refs_wrp_check()'s tag
 * policy: the caller chose the tag.
 *
 * Return: 0; -EINVAL for a buffer of a wrong shape (-E2BIG above 16,384
 * bytes); -ENOSPC when @rows or @out is too small.
 */
int refs_wrp_rows(const struct refs_vbr *v, bool simple, const u8 *buf,
		  u32 len, struct refs_row *rows, u32 max, u32 *n, u8 *out,
		  u32 outlen)
{
	u32 klen = wrp_klen(simple), part, vlen, need, nr, off, at, tag;
	u8 *val, *k;
	int ret;

	if (!v || !rows || !n || !out)
		return -EINVAL;
	ret = wrp_shape(buf, len, &tag);
	if (ret)
		return ret;
	part = refs_wres_part_len(v, klen);
	if (part < 64)
		return -EINVAL;
	need = refs_wrp_rows_buf(v, simple, len, &nr);
	if (nr > max || need > outlen)
		return -ENOSPC;
	vlen = REFS_WRP_VAL_HDR + wrp_pad8(len);
	val = out;
	refs_put_le32(val, 0);
	refs_put_le32(val + 4, len);
	refs_put_le32(val + 8, REFS_WRP_VAL_HDR);
	memcpy(val + REFS_WRP_VAL_HDR, buf, len);
	memset(val + REFS_WRP_VAL_HDR + len, 0, vlen - REFS_WRP_VAL_HDR - len);
	at = vlen;
	*n = 0;
	for (off = 0; off < vlen; off += part) {
		k = out + at;
		refs_put_le32(k, vlen);		/* total (F-REC-027) */
		refs_put_le32(k + 4, off);	/* this part's offset */
		if (simple) {
			refs_put_le16(k + 8, REFS_ATTR_REPARSE);
			refs_put_le32(k + 10, 0);
		} else {
			refs_put_le16(k + 8, 1);	/* one sub-key */
			refs_put_le16(k + 10, 0x8000);	/* compact */
			refs_put_le16(k + 12, REFS_ATTR_REPARSE);
			refs_put_le16(k + 14, 0);
		}
		at += WRP_PREFIX + klen;
		rows[(*n)++] = (struct refs_row){
			.key = k, .key_len = WRP_PREFIX + klen, .val = val + off,
			.val_len = vlen - off < part ? vlen - off : part };
	}
	return 0;
}

/**
 * refs_wrp_build_special() - the buffer of a FIFO, socket or device node
 *	(FR-013)
 * @tag: REFS_TAG_LX_FIFO, REFS_TAG_LX_CHR, REFS_TAG_LX_BLK or
 *	REFS_TAG_AF_UNIX
 * @out: gets the buffer
 * @max: room in @out
 * @olen: set to its length: 8, or 24 for AF_UNIX (Windows' form)
 *
 * Return: 0; -EINVAL for another tag; -ENOSPC when @out is too small.
 */
int refs_wrp_build_special(u32 tag, u8 *out, u32 max, u32 *olen)
{
	u32 len = REFS_WRP_HDR;

	if (!out || !olen)
		return -EINVAL;
	switch (tag) {
	case REFS_TAG_LX_FIFO:
	case REFS_TAG_LX_CHR:
	case REFS_TAG_LX_BLK:
		break;
	case REFS_TAG_AF_UNIX:
		len = REFS_WRP_AF_UNIX_LEN;
		break;
	default:
		return -EINVAL;
	}
	if (max < len)
		return -ENOSPC;
	memset(out, 0, len);
	refs_put_le32(out, tag);
	*olen = len;
	return 0;
}

/**
 * refs_wrp_build_lx_link() - the LX_SYMLINK buffer of a target (FR-011)
 * @target: the target as given to symlink(2), UTF-8
 * @len: its length in bytes, without a terminator
 * @out: gets the buffer
 * @max: room in @out
 * @olen: set to its length (12 + @len)
 *
 * Return: 0; -EINVAL for an empty target or one holding a NUL byte;
 * -ENAMETOOLONG above REFS_WRP_LX_TARGET_MAX bytes; -ENOSPC when @out is
 * too small.
 */
int refs_wrp_build_lx_link(const u8 *target, u32 len, u8 *out, u32 max,
			   u32 *olen)
{
	if (!target || !out || !olen || !len || memchr(target, 0, len))
		return -EINVAL;
	if (len > REFS_WRP_LX_TARGET_MAX)
		return -ENAMETOOLONG;
	if (max < REFS_WRP_HDR + 4 + len)
		return -ENOSPC;
	refs_put_le32(out, REFS_TAG_LX_SYMLINK);
	refs_put_le16(out + 4, 4 + len);
	refs_put_le16(out + 6, 0);
	refs_put_le32(out + REFS_WRP_HDR, REFS_WRP_LX_VERSION);
	memcpy(out + REFS_WRP_HDR + 4, target, len);
	*olen = REFS_WRP_HDR + 4 + len;
	return 0;
}

/* One component of a relative target: ".", ".." or a name 034 creates */
static bool wrp_component_ok(const u8 *s, u32 len)
{
	u8 name[2 * REFS_WNAME_MAX];
	u16 units;

	if (!len)
		return false;
	if ((len == 1 && s[0] == '.') ||
	    (len == 2 && s[0] == '.' && s[1] == '.'))
		return true;
	if (refs_wname_from_utf8(s, len, name, &units))
		return false;
	return !refs_wname_check(name, units);
}

/**
 * refs_wrp_link_form() - the tag symlink(2) stores a target as (owner
 *	decision O-1, FR-011)
 * @target: the target, UTF-8
 * @len: its length in bytes
 *
 * A relative target (not starting with '/') whose every '/'-separated
 * component is ".", ".." or a name Windows' name rules allow (034,
 * refs_wname_check()) becomes a Windows symbolic link; every other target
 * (absolute, with an empty component, a backslash or a name the rules
 * refuse) becomes LX_SYMLINK. The choice depends on the target only.
 *
 * Return: REFS_TAG_SYMLINK or REFS_TAG_LX_SYMLINK; 0 for an empty target
 * or one holding a NUL byte.
 */
u32 refs_wrp_link_form(const u8 *target, u32 len)
{
	u32 i, from = 0;

	if (!target || !len || memchr(target, 0, len))
		return 0;
	if (target[0] == '/')
		return REFS_TAG_LX_SYMLINK;
	for (i = 0; i <= len; i++) {
		if (i < len && target[i] != '/')
			continue;
		if (!wrp_component_ok(target + from, i - from))
			return REFS_TAG_LX_SYMLINK;
		from = i + 1;
	}
	return REFS_TAG_SYMLINK;
}

/* The symbolic link's data: two offsets, two lengths, flags (F-REC-087) */
#define WRP_LINK_HDR		12
#define WRP_LINK_RELATIVE	1	/* flags of a relative target */

/**
 * refs_wrp_build_win_link() - the Windows symbolic link buffer of a
 *	relative target (FR-011, owner decision O-1; F-WR-134 R-2)
 * @target: the target as given to symlink(2), UTF-8; refs_wrp_link_form()
 *	must have chosen REFS_TAG_SYMLINK for it
 * @len: its length in bytes
 * @out: gets the buffer
 * @max: room in @out
 * @olen: set to its length (8 + 12 + twice the name)
 *
 * The layout `mklink` writes for a relative target: print name at offset
 * 0, substitute at offset = print length, the same UTF-16LE name in both
 * (each `/` as `\`), no terminators, flags 1.
 *
 * Return: 0; -EINVAL for a target refs_wrp_link_form() does not give the
 * Windows form; -ENAMETOOLONG when the buffer would pass REFS_WRP_MAX;
 * -ENOSPC when @out is too small.
 */
int refs_wrp_build_win_link(const u8 *target, u32 len, u8 *out, u32 max,
			    u32 *olen)
{
	u8 tmp[2 * REFS_WNAME_MAX];
	u32 i, from = 0, at = 0, room;
	u8 *name;
	u16 units;

	if (!out || !olen ||
	    refs_wrp_link_form(target, len) != REFS_TAG_SYMLINK)
		return -EINVAL;
	if (max < REFS_WRP_HDR + WRP_LINK_HDR)
		return -ENOSPC;
	/* the print name, at most half of what is left after the headers */
	room = (max < REFS_WRP_MAX ? max : REFS_WRP_MAX) - REFS_WRP_HDR -
	       WRP_LINK_HDR;
	room /= 2;
	name = out + REFS_WRP_HDR + WRP_LINK_HDR;
	for (i = 0; i <= len; i++) {
		if (i < len && target[i] != '/')
			continue;
		if (from) {
			if (at + 2 > room)
				goto big;
			refs_put_le16(name + at, '\\');
			at += 2;
		}
		if (refs_wname_from_utf8(target + from, i - from, tmp, &units))
			return -EINVAL;
		if (at + 2 * units > room)
			goto big;
		memcpy(name + at, tmp, 2 * units);
		at += 2 * units;
		from = i + 1;
	}
	/* the substitute name: the same name right after the print name */
	memcpy(name + at, name, at);
	refs_put_le32(out, REFS_TAG_SYMLINK);
	refs_put_le16(out + 4, WRP_LINK_HDR + 2 * at);
	refs_put_le16(out + 6, 0);
	refs_put_le16(out + 8, at);		/* substitute offset */
	refs_put_le16(out + 10, at);		/* substitute length */
	refs_put_le16(out + 12, 0);		/* print name offset */
	refs_put_le16(out + 14, at);		/* print name length */
	refs_put_le32(out + 16, WRP_LINK_RELATIVE);
	*olen = REFS_WRP_HDR + WRP_LINK_HDR + 2 * at;
	return 0;
big:
	return max < REFS_WRP_MAX ? -ENOSPC : -ENAMETOOLONG;
}
