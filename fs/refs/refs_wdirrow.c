// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wdirrow.c - the rows of a directory table (spec 034 T011): keys and
 * values of 0x10, 0x20, 0x30 and 0x40 rows. Records (the values of 0x10,
 * 0x30 sub-type 1 and 0x40 rows) come from refs_wrec.c.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed, all V:
 *  - keys start with a u16 key type: 0x10 + u16 0 (4 bytes, F-NS-002);
 *    0x20 and 0x40: u16 0x8000, u32 0, u64 file number, u64 0 or the
 *    holding directory's object ID (24 bytes, F-NS-004, F-NS-005); 0x30:
 *    u16 sub-type, the name in UTF-16LE (F-NS-003);
 *  - the named 0x20 value: u64 0, u16 0x0C, u16 the name length in bytes,
 *    the name, padded to a multiple of 8 (F-NS-004; the padding is free,
 *    written as zeros);
 *  - the forwarding 0x20 values of 24 bytes: u64 1, the new number, the
 *    new directory (a file moved on 3.4); u64 2, the number, the directory
 *    holding the 0x40 record (F-WR-026, F-NS-042);
 *  - the sub-type 2 reference value (F-NS-010 to F-NS-017): file number,
 *    directory object ID, four times, allocated size, size, attributes,
 *    reparse tag; 72 bytes on 3.4 and 3.7, 84 on 3.14, the rest zero.
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wdirrow.h"

/* The u16 after the key type of 0x20 and 0x40 keys (F-NS-004, F-NS-005) */
#define WD_KEY_8000	0x8000
/* The named 0x20 value: offset of the name (F-NS-004) */
#define WD_NAMED_OFF	0x0C

/**
 * refs_wdir_own_key() - the key of a directory's own record row (F-NS-002)
 * @k: REFS_WDIR_OWN_KEY_LEN bytes
 */
void refs_wdir_own_key(u8 *k)
{
	refs_put_le16(k, REFS_WDIR_KEY_OWN);
	refs_put_le16(k + 2, 0);
}

static void id_like_key(u16 type, u64 number, u64 dir, u8 *k)
{
	memset(k, 0, REFS_WDIR_ID_KEY_LEN);
	refs_put_le16(k, type);
	refs_put_le16(k + 2, WD_KEY_8000);
	refs_put_le64(k + 8, number);
	refs_put_le64(k + 16, dir);
}

/**
 * refs_wdir_id_key() - the key of a file's 0x20 row (F-NS-004)
 * @number: the file number
 * @k: REFS_WDIR_ID_KEY_LEN bytes
 */
void refs_wdir_id_key(u64 number, u8 *k)
{
	id_like_key(REFS_WDIR_KEY_ID, number, 0, k);
}

/**
 * refs_wdir_id_key_1x() - the key of a file's 0x20 row on 1.x (F-V1X-053)
 * @dir: the object ID of the folder the file was created in
 * @number: the file number
 * @k: REFS_WDIR_ID_KEY_LEN bytes
 */
void refs_wdir_id_key_1x(u64 dir, u64 number, u8 *k)
{
	id_like_key(REFS_WDIR_KEY_ID, dir, number, k);
}

/**
 * refs_wdir_id_named() - the named form of a 0x20 value (F-NS-004)
 * @name: the name, UTF-16LE, exactly the units of the 0x30 row
 * @units: its length, 1 to 255
 * @val: REFS_WDIR_NAMED_MAX bytes
 * @len: set to the value's length (a multiple of 8)
 *
 * Return: 0 or -EINVAL.
 */
int refs_wdir_id_named(const u8 *name, u16 units, u8 *val, u32 *len)
{
	u32 nb = 2u * units;

	if (!name || !units || units > 255)
		return -EINVAL;
	*len = (WD_NAMED_OFF + nb + 7) & ~7U;
	memset(val, 0, *len);
	refs_put_le16(val + 8, WD_NAMED_OFF);
	refs_put_le16(val + 10, nb);
	memcpy(val + WD_NAMED_OFF, name, nb);
	return 0;
}

/**
 * refs_wdir_id_fwd() - a 24-byte forwarding 0x20 value (F-WR-026)
 * @form: REFS_WDIR_FWD_MOVED or REFS_WDIR_FWD_REC40
 * @number: the new number (form 1) or the same number (form 2)
 * @dir: the new directory (form 1) or the directory holding the 0x40 row
 * @val: REFS_WDIR_FWD_LEN bytes
 */
void refs_wdir_id_fwd(u64 form, u64 number, u64 dir, u8 *val)
{
	refs_put_le64(val, form);
	refs_put_le64(val + 8, number);
	refs_put_le64(val + 16, dir);
}

/**
 * refs_wdir_name_key() - the key of a 0x30 name row (F-NS-003)
 * @subtype: REFS_WDIR_SUB_RECORD or REFS_WDIR_SUB_REF
 * @name: the name, UTF-16LE
 * @units: its length, 1 to 255 (F-NS-038)
 * @k: REFS_WDIR_NAME_KEY_MAX bytes
 * @len: set to the key's length
 *
 * Return: 0 or -EINVAL.
 */
int refs_wdir_name_key(u16 subtype, const u8 *name, u16 units, u8 *k,
		       u16 *len)
{
	if (!name || !units || units > 255 ||
	    (subtype != REFS_WDIR_SUB_RECORD && subtype != REFS_WDIR_SUB_REF))
		return -EINVAL;
	refs_put_le16(k, REFS_WDIR_KEY_NAME);
	refs_put_le16(k + 2, subtype);
	memcpy(k + 4, name, 2u * units);
	*len = 4 + 2 * units;
	return 0;
}

/**
 * refs_wdir_rec40_key() - the key of a 0x40 record row (F-NS-005)
 * @number: the file number
 * @dir: the object ID of the directory whose table holds the row
 * @k: REFS_WDIR_REC40_KEY_LEN bytes
 */
void refs_wdir_rec40_key(u64 number, u64 dir, u8 *k)
{
	id_like_key(REFS_WDIR_KEY_REC40, number, dir, k);
}

/**
 * refs_wdir_ref_val() - a sub-type 2 reference value (F-NS-010 to
 *	F-NS-017)
 * @len: the version's length, 72 (3.4, 3.7) or 84 (3.14) (policy
 *	ref_row_len)
 * @r: the fields
 * @val: @len bytes
 *
 * Return: 0 or -EINVAL for another length.
 */
int refs_wdir_ref_val(u32 len, const struct refs_wdir_ref *r, u8 *val)
{
	int i;

	if (len != 72 && len != REFS_WDIR_REF_MAX)
		return -EINVAL;
	memset(val, 0, len);
	refs_put_le64(val, r->number);
	refs_put_le64(val + 0x08, r->dir);
	for (i = 0; i < 4; i++)
		refs_put_le64(val + 0x10 + 8 * i, r->times[i]);
	refs_put_le64(val + 0x30, r->alloc);
	refs_put_le64(val + 0x38, r->size);
	refs_put_le32(val + 0x40, r->attr);
	refs_put_le32(val + 0x44, r->reparse);
	return 0;
}
