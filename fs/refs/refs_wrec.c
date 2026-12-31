// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wrec.c - records of the namespace writer (spec 034 part C, T009,
 * T010, T013): the standard information, the `$I30` and name rows of a
 * directory record, the new file and directory records, and the patches
 * of a record's standard information. mkfs.refs builds the records of a
 * fresh volume with the same functions.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed, all V:
 *  - a record is an embedded table: index root, the 128-byte standard
 *    information as table-specific area, the index header, the rows, the
 *    key index; its size is fixed on 3.4 and 3.7 (files 640 and 800,
 *    directories 640) and fit to size on 3.14 (F-WR-095, built by
 *    refs_wbulk_embedded());
 *  - the standard information fields (F-REC-010 to F-REC-026) and the
 *    values of a new file and directory (F-WR-043 corrected 2026-12-06,
 *    F-WR-110: link count 1 at +0x70; a directory's attributes 0);
 *  - inheritance of 0x2000 and 0x8000, and of the 3.14 case-sensitive
 *    bit by new directories (F-WR-063, F-FEAT-002, F-WR-075, F-WR-114);
 *  - the `$I30` row (F-WR-043: 12-byte header, the constant 128-byte body,
 *    140 bytes stored, 148 on 3.4; key simple on 3.4, composite form 5 on
 *    3.7 and 3.14);
 *  - the name row of a directory record (F-WR-043, F-WR-110): 0x39 on 3.7
 *    and 3.14 (value = the key part), 0x38 on 3.4;
 *  - the empty data rows of a new file (035, refs_wdata_empty_rows());
 *    3.14 files with resident data carry flag 0x8 (F-REC-015, F-WR-043).
 *
 *  - the stored length of a 3.4 0x38 value: 12 + the data length
 *    (0x52 + 2 x units) rounded up to 8, zero padding, the key prefix
 *    holding the stored length (F-WR-043, Q-103 part 4 (1)); a new
 *    folder's 0x38 carries the creation moment four times and the
 *    attributes with 0x10000000 (F-WR-043, F-NS-022).
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wbulk.h"
#include "refs_wdata.h"
#include "refs_wns.h"
#include "refs_wrec.h"
#include "refs_wver.h"

/* The 8-byte prefix of an attribute row's key: u32 value length, u32 0 */
#define WR_PREFIX	8
/* `$I30` value: header and the constant body (F-WR-043) */
#define WR_I30_HDR	12
#define WR_I30_BODY	128
#define WR_I30_PAD_34	8
#define WR_I30_KEYROOM	32
/* The 3.4 0x38 value: header, data offsets (F-WR-043, F-WR-110) */
#define WR_N38_HDR	12
#define WR_N38_PARENT	0x08
#define WR_N38_TIMES	0x10
#define WR_N38_ATTR	0x40
#define WR_N38_NLEN	0x48
#define WR_N38_4E	0x4E
#define WR_N38_50	0x50
#define WR_N38_NAME	0x52
/* The 0x39 key part: sub-key, parent, u64 0, then the name (F-WR-043) */
#define WR_N39_NAME	24
#define WR_NAME_KEYROOM	(WR_PREFIX + WR_N39_NAME + 2 * 255 + 2)
#define WR_ATTR_N38	0x38
#define WR_ATTR_N39	0x39
#define WR_ATTR_I30	0x90
/* Work room for the data rows of an empty file (035) */
#define WR_DATA_BUF	1024

/* The constant start of the `$I30` body (F-WR-043); the rest is zero */
static const u8 wr_i30_start[] = {
	0x30, 0x00, 0x00, 0x00, 0x40, 0x02, 0x01, 0x00,
	0x16, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
	0x70, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00,
};

/**
 * refs_wrec_si_put() - write a standard information
 * @si: REFS_WREC_SI_LEN bytes
 * @s: the field values (F-REC-010 to F-REC-026); every other byte is 0
 */
void refs_wrec_si_put(u8 *si, const struct refs_wrec_si *s)
{
	int i;

	memset(si, 0, REFS_WREC_SI_LEN);
	for (i = 0; i < 4; i++)
		refs_put_le64(si + REFS_WREC_SI_CTIME + 8 * i, s->times[i]);
	refs_put_le32(si + REFS_WREC_SI_ATTR, s->attr);
	refs_put_le32(si + REFS_WREC_SI_FLAGS, s->flags);
	refs_put_le32(si + REFS_WREC_SI_SEC, s->sd_hash);
	refs_put_le32(si + REFS_WREC_SI_SEC + 4, s->sd_index);
	refs_put_le64(si + REFS_WREC_SI_SIZE, s->size);
	refs_put_le64(si + REFS_WREC_SI_ALLOC, s->alloc);
	refs_put_le64(si + REFS_WREC_SI_USN, s->usn);
	refs_put_le64(si + REFS_WREC_SI_USN + 8, s->journal);
	refs_put_le64(si + REFS_WREC_SI_NUMBER, s->number);
	refs_put_le64(si + REFS_WREC_SI_ORIG, s->orig_number);
	refs_put_le64(si + REFS_WREC_SI_ORIG + 8, s->orig_dir);
	refs_put_le32(si + REFS_WREC_SI_LINKS, s->links);
}

/**
 * refs_wrec_inherit() - the attributes of a new file or directory
 * @parent_attr: the parent directory's attributes
 * @dir: the new entry is a directory
 *
 * Not-content-indexed (0x2000) and integrity (0x8000) come from the
 * parent, never hidden, system or read-only (F-WR-063, F-FEAT-002,
 * F-WR-075, F-WR-114); a file adds archive 0x20 (a directory's own
 * record adds 0x10000000 on 3.4 and 3.7, refs_wrec_new_dir()).
 *
 * Return: the attribute word.
 */
u32 refs_wrec_inherit(u32 parent_attr, bool dir)
{
	u32 a = parent_attr & (REFS_WREC_ATTR_NOT_INDEXED |
			       REFS_WREC_ATTR_INTEGRITY);

	return dir ? a : a | REFS_WREC_ATTR_ARCHIVE;
}

static u32 put_name(u8 *p, const u8 *name, u16 units)
{
	memcpy(p, name, 2u * units);
	return 2u * units;
}

/**
 * refs_wrec_i30_row() - the `$I30` row of a directory record (F-WR-043)
 * @vkey: version key (refs_wver_key())
 * @r: gets the row; key and value point into @buf
 * @buf: storage
 * @buflen: its size (REFS_WREC_ROWBUF)
 *
 * Return: 0, -EINVAL for another version, -ENOSPC for a small @buf.
 */
int refs_wrec_i30_row(u8 vkey, struct refs_row *r, u8 *buf, u32 buflen)
{
	static const u8 i30[8] = { '$', 0, 'I', 0, '3', 0, '0', 0 };
	u32 vlen = WR_I30_HDR + WR_I30_BODY;
	u8 *k = buf, *val = buf + WR_I30_KEYROOM;
	u32 kl;

	if (!refs_wver_rf_built(vkey))
		return -EINVAL;
	if (refs_wver_rf34(vkey))
		vlen += WR_I30_PAD_34;
	if (buflen < WR_I30_KEYROOM + vlen)
		return -ENOSPC;
	memset(buf, 0, WR_I30_KEYROOM + vlen);
	refs_put_le32(val + 4, WR_I30_BODY);
	refs_put_le32(val + 8, WR_I30_HDR);
	memcpy(val + WR_I30_HDR, wr_i30_start, sizeof(wr_i30_start));
	refs_put_le32(k, vlen);
	if (refs_wver_rf34(vkey)) {
		/* simple key: type 0x90, u16 0, the name (F-REC-028) */
		refs_put_le16(k + WR_PREFIX, WR_ATTR_I30);
		memcpy(k + WR_PREFIX + 4, i30, sizeof(i30));
		kl = WR_PREFIX + 4 + sizeof(i30);
	} else {
		/* composite: u16 2, 0x8000, 0x90, form 5, the name */
		refs_put_le16(k + WR_PREFIX, 2);
		refs_put_le16(k + WR_PREFIX + 2, 0x8000);
		refs_put_le16(k + WR_PREFIX + 4, WR_ATTR_I30);
		refs_put_le16(k + WR_PREFIX + 6, 5);
		memcpy(k + WR_PREFIX + 8, i30, sizeof(i30));
		kl = WR_PREFIX + 8 + sizeof(i30);
	}
	*r = (struct refs_row){ .key = k, .key_len = kl, .val = val,
				.val_len = vlen };
	return 0;
}

/**
 * refs_wrec_n38_len() - the stored length of a 3.4 0x38 value
 * @units: the name's length in code units
 *
 * F-WR-043 (Q-103 part 4 (1), V): 12 + the data length 0x52 + 2 x units
 * rounded up to 8 (100 bytes for 1 unit, 108 for 5 or 6, 140 for 20).
 *
 * Return: bytes.
 */
u32 refs_wrec_n38_len(u16 units)
{
	return WR_N38_HDR + ((WR_N38_NAME + 2u * units + 7) & ~7U);
}

/**
 * refs_wrec_n38_word3() - the third header word of an upgraded 0x38 row
 * @v: the volume's boot sector
 *
 * On a 3.4 volume upgraded to 3.7 or 3.14 (flag 0x20 clear) a folder's
 * name row stays 3.4's 0x38 row; Server 2022 writes 0x1000C as the value
 * header's third word, Server 2025 0xC (F-WR-125 Q-107 (1)). The volume
 * does not name the server that wrote it; Server 2022 upgrades 3.4 to 3.7
 * and Server 2025 to 3.14 (Q-107 (2)), so the version picks the word as
 * that server writes it on its own upgrade.
 *
 * Return: the word, or 0 when the volume is not such an upgrade.
 */
u32 refs_wrec_n38_word3(const struct refs_vbr *v)
{
	if (!v || refs_wver_rf34(refs_wver_key(v)) || !refs_wns_rules34(v))
		return 0;
	return refs_wver_key(v) == 7 ? 0x1000C : 0xC;
}

/**
 * refs_wrec_name_row() - the own name row of a directory record
 * @vkey: version key (refs_wver_key())
 * @parent: the parent directory's object ID
 * @name: the name, UTF-16LE
 * @units: its length, 1 to 255 code units
 * @n38: 3.4 only: times, attributes and the stored length of the value
 * @r: gets the row; key and value point into @buf
 * @buf: storage
 * @buflen: its size (REFS_WREC_ROWBUF)
 *
 * 3.7 and 3.14: a 0x39 row whose key after the prefix is u16 2, 0x8000,
 * 0x39, 0x0D, the parent, u64 0 and the name, and whose value repeats that
 * key part (F-WR-043). 3.4: a 0x38 row with a simple key and the value
 * header u32 0, u32 0x52 + 2 x units, u32 0x1000C, then the data: +0x08
 * the parent, +0x10 the four times, +0x40 the attributes, +0x48 u16 the
 * length, +0x4E u16 0x30, +0x50 u16 2, +0x52 the name, zeros up to the
 * value length (F-WR-043 corrected, F-WR-110). 3.7 and 3.14 with
 * @n38->word3 set: the upgraded-3.4 0x38 row (struct refs_wrec_n38).
 *
 * Return: 0, -EINVAL for a bad argument or a 3.4 length that does not
 * hold the name, -ENOSPC for a small @buf.
 */
int refs_wrec_name_row(u8 vkey, u64 parent, const u8 *name, u16 units,
		       const struct refs_wrec_n38 *n38, struct refs_row *r,
		       u8 *buf, u32 buflen)
{
	u8 *k = buf, *d = buf + WR_NAME_KEYROOM;
	u32 kp, i;

	if (!name || !units || units > 255 ||
	    !refs_wver_rf_built(vkey) || (refs_wver_rf34(vkey) && !n38))
		return -EINVAL;
	if (!refs_wver_rf34(vkey) && n38 && n38->word3) {
		u32 vl = n38->val_len;

		if (vl < WR_N38_HDR + WR_N38_NAME + 2u * units)
			return -EINVAL;
		if (buflen < WR_NAME_KEYROOM + vl)
			return -ENOSPC;
		memset(buf, 0, WR_NAME_KEYROOM + vl);
		refs_put_le32(k, vl);
		/* composite: u16 1, 0x8000, 0x38, u16 0 (F-WR-125 Q-107) */
		refs_put_le16(k + WR_PREFIX, 1);
		refs_put_le16(k + WR_PREFIX + 2, 0x8000);
		refs_put_le16(k + WR_PREFIX + 4, WR_ATTR_N38);
		refs_put_le32(d + 4, WR_N38_NAME + 2u * units);
		refs_put_le32(d + 8, n38->word3);
		d += WR_N38_HDR;
		refs_put_le64(d + WR_N38_PARENT, parent);
		refs_put_le16(d + WR_N38_NLEN, units);
		put_name(d + WR_N38_NAME, name, units);
		*r = (struct refs_row){ .key = k, .key_len = WR_PREFIX + 8,
					.val = buf + WR_NAME_KEYROOM,
					.val_len = vl };
		return 0;
	}
	if (refs_wver_rf34(vkey)) {
		u32 vl = n38->val_len;

		if (vl < WR_N38_HDR + WR_N38_NAME + 2u * units)
			return -EINVAL;
		if (buflen < WR_NAME_KEYROOM + vl)
			return -ENOSPC;
		memset(buf, 0, WR_NAME_KEYROOM + vl);
		refs_put_le32(k, vl);
		k[WR_PREFIX] = WR_ATTR_N38;
		refs_put_le32(d + 4, WR_N38_NAME + 2u * units);
		refs_put_le32(d + 8, 0x1000C);
		d += WR_N38_HDR;
		refs_put_le64(d + WR_N38_PARENT, parent);
		for (i = 0; i < 4; i++)
			refs_put_le64(d + WR_N38_TIMES + 8 * i, n38->time);
		refs_put_le32(d + WR_N38_ATTR, n38->attr);
		refs_put_le16(d + WR_N38_NLEN, units);
		refs_put_le16(d + WR_N38_4E, 0x30);
		refs_put_le16(d + WR_N38_50, 2);
		put_name(d + WR_N38_NAME, name, units);
		*r = (struct refs_row){ .key = k, .key_len = WR_PREFIX + 6,
					.val = buf + WR_NAME_KEYROOM,
					.val_len = vl };
		return 0;
	}
	kp = WR_N39_NAME + 2u * units;
	if (buflen < WR_NAME_KEYROOM + kp)
		return -ENOSPC;
	memset(buf, 0, WR_NAME_KEYROOM + kp);
	refs_put_le32(k, kp);
	refs_put_le16(k + WR_PREFIX, 2);
	refs_put_le16(k + WR_PREFIX + 2, 0x8000);
	refs_put_le16(k + WR_PREFIX + 4, WR_ATTR_N39);
	refs_put_le16(k + WR_PREFIX + 6, 0x0D);
	refs_put_le64(k + WR_PREFIX + 8, parent);
	put_name(k + WR_PREFIX + WR_N39_NAME, name, units);
	memcpy(d, k + WR_PREFIX, kp);
	*r = (struct refs_row){ .key = k, .key_len = WR_PREFIX + kp, .val = d,
				.val_len = kp };
	return 0;
}

/**
 * refs_wrec_build() - a record or table value as an embedded root
 * @v: geometry of the volume
 * @table_id: the table its child pages would belong to (F-REC-008)
 * @schema: the schema (F-REC-003 to F-REC-005)
 * @root16: index root +0x16 (F-BTREE-065)
 * @si: the table-specific area: the standard information
 *	(REFS_WREC_SI_LEN bytes) of a record, NULL for zeros
 * @rows: the rows in key order
 * @n: their number
 * @out: gets the value
 * @max: room in @out
 * @len: set to its length
 *
 * Return: 0 or refs_wbulk_embedded()'s error (-E2BIG when the rows do not
 * fit the version's size, F-WR-095).
 */
int refs_wrec_build(const struct refs_vbr *v, u64 table_id, u32 schema,
		    u16 root16, const u8 *si, const struct refs_row *rows,
		    u32 n, u8 *out, u32 max, u32 *len)
{
	struct refs_wbulk w = {};

	w.v = v;
	w.table_id = table_id;
	w.schema = schema;
	w.tsa = si;
	w.tsa_len = REFS_WREC_SI_LEN;
	w.root16 = root16;
	return refs_wbulk_embedded(&w, rows, n, out, max, len);
}

/* Offset and width of a field of the standard information; no width: none */
struct wr_field {
	u8 off;
	u8 width;
};

/* 3.x (F-REC-010 to F-REC-025) */
static const struct wr_field wr_fields[REFS_WREC_F_COUNT] = {
	[REFS_WREC_F_CTIME] = { REFS_WREC_SI_CTIME, 8 },
	[REFS_WREC_F_WTIME] = { REFS_WREC_SI_WTIME, 8 },
	[REFS_WREC_F_CHTIME] = { REFS_WREC_SI_CHTIME, 8 },
	[REFS_WREC_F_ATIME] = { REFS_WREC_SI_ATIME, 8 },
	[REFS_WREC_F_ATTR] = { REFS_WREC_SI_ATTR, 4 },
	[REFS_WREC_F_FLAGS] = { REFS_WREC_SI_FLAGS, 4 },
	[REFS_WREC_F_SEC] = { REFS_WREC_SI_SEC, 8 },
	[REFS_WREC_F_SIZE] = { REFS_WREC_SI_SIZE, 8 },
	[REFS_WREC_F_ALLOC] = { REFS_WREC_SI_ALLOC, 8 },
	[REFS_WREC_F_USN] = { REFS_WREC_SI_USN, 8 },
	[REFS_WREC_F_JOURNAL] = { REFS_WREC_SI_USN + 8, 8 },
	[REFS_WREC_F_EA] = { REFS_WREC_SI_EA, 4 },
	[REFS_WREC_F_REPARSE] = { REFS_WREC_SI_REPARSE, 4 },
	[REFS_WREC_F_NUMBER] = { REFS_WREC_SI_NUMBER, 8 },
	[REFS_WREC_F_COUNTER] = { REFS_WREC_SI_NUMBER, 8 },
	[REFS_WREC_F_ORIG_NUMBER] = { REFS_WREC_SI_ORIG, 8 },
	[REFS_WREC_F_ORIG_DIR] = { REFS_WREC_SI_ORIG + 8, 8 },
	[REFS_WREC_F_LINKS] = { REFS_WREC_SI_LINKS, 4 },
	[REFS_WREC_F_STREAM_ID] = { REFS_WREC_SI_STREAM_ID, 4 },
};

/*
 * 1.1 and 1.2 (F-V1X-018, F-V1X-036, F-V1X-037, F-V1X-046). A moved file
 * keeps its first folder and number there, so there are no fields for them;
 * the link count is a u16.
 */
static const struct wr_field wr_fields_1x[REFS_WREC_F_COUNT] = {
	[REFS_WREC_F_CTIME] = { REFS_WREC_SI_CTIME, 8 },
	[REFS_WREC_F_WTIME] = { REFS_WREC_SI_WTIME, 8 },
	[REFS_WREC_F_CHTIME] = { REFS_WREC_SI_CHTIME, 8 },
	[REFS_WREC_F_ATIME] = { REFS_WREC_SI_ATIME, 8 },
	[REFS_WREC_F_ATTR] = { REFS_WREC_SI_ATTR, 4 },
	[REFS_WREC_F_FLAGS] = { REFS_WREC_SI_FLAGS, 4 },
	[REFS_WREC_F_HOME] = { REFS_V1X_SI_HOME_OFF, 8 },
	[REFS_WREC_F_NUMBER] = { REFS_V1X_SI_FILENO_OFF, 8 },
	[REFS_WREC_F_SEC] = { REFS_V1X_SI_SEC_OFF, 8 },
	[REFS_WREC_F_SIZE] = { REFS_V1X_SI_SIZE_OFF, 8 },
	[REFS_WREC_F_ALLOC] = { REFS_V1X_SI_ALLOC_OFF, 8 },
	[REFS_WREC_F_USN] = { REFS_V1X_SI_USN_OFF, 8 },
	[REFS_WREC_F_JOURNAL] = { REFS_V1X_SI_USN_OFF + 8, 8 },
	[REFS_WREC_F_EA] = { REFS_V1X_SI_EA_OFF, 4 },
	[REFS_WREC_F_REPARSE] = { REFS_V1X_SI_REPARSE_OFF, 4 },
	[REFS_WREC_F_COUNTER] = { REFS_V1X_SI_COUNTER_OFF, 8 },
	[REFS_WREC_F_LINKS] = { REFS_V1X_SI_LINKS_OFF, 2 },
};

/* The place of @f in the records of a version, NULL when they have none */
static const struct wr_field *wr_field(u8 vkey, enum refs_wrec_field f)
{
	const struct wr_field *t = refs_wver_rf1x(vkey) ? wr_fields_1x :
							  wr_fields;

	return (u32)f < REFS_WREC_F_COUNT && t[f].width ? &t[f] : NULL;
}

/*
 * The standard information of a found record: the index root's header
 * offset 0xA8 and fixed size 0x28 put it at +0x28 (F-REC-009, F-WR-095,
 * F-V1X-018); a record of another form is not edited
 */
static int si_check(const u8 *rec, u32 len, enum refs_wrec_field f)
{
	if (!rec || (u32)f >= REFS_WREC_F_COUNT)
		return -EINVAL;
	if (len < REFS_REC_IHDR_OFF || refs_le32(rec) != REFS_REC_IHDR_OFF ||
	    refs_le16(rec + 4) != REFS_WREC_SI0)
		return -REFS_EFSCORRUPTED;
	return 0;
}

/**
 * refs_wrec_peek_si() - a field of a record the caller has checked
 * @vkey: version key of the volume (refs_wver_key())
 * @rec: the record value, at least REFS_REC_IHDR_OFF bytes
 * @f: the field
 *
 * Return: the field, 0 when the version's records do not have it.
 */
u64 refs_wrec_peek_si(u8 vkey, const u8 *rec, enum refs_wrec_field f)
{
	const struct wr_field *w = wr_field(vkey, f);

	if (!w)
		return 0;
	rec += REFS_WREC_SI0 + w->off;
	return w->width == 2 ? refs_le16(rec) :
	       w->width == 4 ? refs_le32(rec) : refs_le64(rec);
}

/**
 * refs_wrec_poke_si() - set a field of a record the caller has checked
 * @vkey: version key of the volume
 * @rec: the record value, at least REFS_REC_IHDR_OFF bytes
 * @f: the field; one the version's records do not have is not written
 * @value: the new value, cut to the field's width
 */
void refs_wrec_poke_si(u8 vkey, u8 *rec, enum refs_wrec_field f, u64 value)
{
	const struct wr_field *w = wr_field(vkey, f);

	if (!w)
		return;
	rec += REFS_WREC_SI0 + w->off;
	if (w->width == 2)
		refs_put_le16(rec, (u16)value);
	else if (w->width == 4)
		refs_put_le32(rec, (u32)value);
	else
		refs_put_le64(rec, value);
}

/**
 * refs_wrec_patch_si() - change one field of a record's standard
 *	information in place (T013, 035 T016)
 * @vkey: version key of the volume (refs_wver_key())
 * @rec: the record value (a copy of the found value; its length stays)
 * @len: its length
 * @f: the field
 * @value: the new value (a narrower field takes the low part; a larger
 *	value is refused)
 *
 * Only the field's bytes change; the caller writes the record back through
 * 032's update of the row that holds it.
 *
 * Return: 0, -EINVAL, -EOPNOTSUPP for a field the version's records do not
 * have, -ERANGE for a value wider than the field, -REFS_EFSCORRUPTED for a
 * record without the standard information form.
 */
int refs_wrec_patch_si(u8 vkey, u8 *rec, u32 len, enum refs_wrec_field f,
		       u64 value)
{
	const struct wr_field *w = wr_field(vkey, f);
	int ret = si_check(rec, len, f);

	if (ret)
		return ret;
	if (!w)
		return -EOPNOTSUPP;
	if (w->width < 8 && value >> (8 * w->width))
		return -ERANGE;
	refs_wrec_poke_si(vkey, rec, f, value);
	return 0;
}

/**
 * refs_wrec_get_si() - read one field of a record's standard information
 * @vkey: version key of the volume
 * @rec: the record value
 * @len: its length
 * @f: the field
 * @value: set to the field
 *
 * Return: as refs_wrec_patch_si().
 */
int refs_wrec_get_si(u8 vkey, const u8 *rec, u32 len, enum refs_wrec_field f,
		     u64 *value)
{
	int ret = si_check(rec, len, f);

	if (ret)
		return ret;
	if (!wr_field(vkey, f))
		return -EOPNOTSUPP;
	*value = refs_wrec_peek_si(vkey, rec, f);
	return 0;
}

/* The version's policy for a 3.4, 3.7 or 3.14 volume with default checksums */
static int wr_policy(const struct refs_vbr *v, const struct refs_wns_policy **p)
{
	if (!v)
		return -EOPNOTSUPP;
	return refs_wns_policy_get(refs_wver_key(v), p);
}

/**
 * refs_wrec_new_file() - the record of a new empty file (FR-012, FR-013)
 * @v: geometry of the volume
 * @in: holder, time, the parent's attributes, security reference, number
 * @out: gets the record
 * @max: room in @out (REFS_WREC_MAX)
 * @len: set to its length: 400 (3.1, 3.2), 640 (3.4), 800 (3.7), 312
 *	(3.14)
 *
 * Standard information: four equal times, attributes 0x20 and the
 * inherited bits, +0x24 0x8 on 3.14 (resident data), the security
 * reference, sizes 0, +0x58 the file number, link count 1, every other
 * byte 0 (F-WR-043). Rows: 035's empty data form, integrity when the file
 * inherits 0x8000 (F-WR-075). Index root +0x16 0 (F-WR-095); on 3.1 and
 * 3.2 the file's own checksum type (F-WR-132 W-14). On 3.1 and
 * 3.2 the record comes without rows: they live in a leaf page below it
 * (F-WR-087 byte map), which the caller makes by inserting
 * refs_wdata_empty_rows() through the tree writer (refs_wns_create()).
 *
 * Return: 0, -EINVAL, -EOPNOTSUPP for another version, -ENOMEM, or the
 * builders' errors.
 */
int refs_wrec_new_file(const struct refs_vbr *v, const struct refs_wrec_new *in,
		       u8 *out, u32 max, u32 *len)
{
	const struct refs_wns_policy *pol;
	struct refs_wrec_si s = {};
	struct refs_row rows[2];
	u8 si[REFS_WREC_SI_LEN];
	u8 *buf;
	u32 n, i;
	int ret;

	if (!in || !out || !len)
		return -EINVAL;
	ret = wr_policy(v, &pol);
	if (ret)
		return ret;
	for (i = 0; i < 4; i++)
		s.times[i] = in->time;
	s.attr = refs_wrec_inherit(in->parent_attr, false);
	s.flags = pol->resident_empty ? REFS_WREC_FLAG_RESIDENT : 0;
	s.sd_hash = in->sd_hash;
	s.sd_index = in->sd_index;
	s.number = in->number;
	s.links = 1;
	refs_wrec_si_put(si, &s);
	buf = refs_alloc(WR_DATA_BUF);
	if (!buf)
		return -ENOMEM;
	ret = refs_wdata_empty_rows(v, s.attr & REFS_WREC_ATTR_INTEGRITY, rows,
				    ARRAY_SIZE(rows), &n, buf, WR_DATA_BUF);
	/* 3.1/3.2: the rows go to the record's leaf page (the caller's) */
	if (refs_wver_rf31(refs_wver_key(v)))
		n = 0;
	/*
	 * 3.1/3.2: the record root's +0x16 is the file's own integrity
	 * checksum type (F-WR-132 W-14: 1 at 4 KiB, 2 at 64 KiB; 0 without
	 * integrity), as its data stream table's
	 */
	if (!ret)
		ret = refs_wrec_build(v, in->holder, pol->file_schema,
				      refs_wver_rf31(refs_wver_key(v)) &&
				      (s.attr & REFS_WREC_ATTR_INTEGRITY) ?
				      (v->cluster_size == 4096 ?
				       REFS_CSUM_CRC32C : REFS_CSUM_CRC64) : 0,
				      si, rows, n, out, max, len);
	refs_free(buf);
	if (!ret && pol->file_rec_len && *len != pol->file_rec_len)
		ret = -EINVAL;
	return ret;
}

/*
 * The standard information of a new directory's own record and the
 * attributes its name row repeats (refs_wrec_new_dir())
 */
static int dir_si(const struct refs_vbr *v, const struct refs_wns_policy *pol,
		  const struct refs_wrec_new *in, u8 *si, u32 *attr)
{
	struct refs_wrec_si s = {};
	u32 i;

	for (i = 0; i < 4; i++)
		s.times[i] = in->time;
	s.attr = refs_wrec_inherit(in->parent_attr, true);
	/* F-WR-043 (corrected 2026-12-06): 0x10000000 at mkdir on 3.4/3.7 */
	if (refs_wver_key(v) != 14)
		s.attr |= REFS_WREC_ATTR_DIR_FORM;
	if (pol->case_sensitive)
		s.flags = in->parent_flags & REFS_WREC_FLAG_CASE;
	s.sd_hash = in->sd_hash;
	s.sd_index = in->sd_index;
	s.number = pol->rec_counter ? 1 : 0;
	s.links = 1;
	refs_wrec_si_put(si, &s);
	*attr = s.attr;
	return 0;
}

/**
 * refs_wrec_dir_rows() - the rows of a new directory's own record
 * @v: geometry of the volume
 * @in: as for refs_wrec_new_dir()
 * @rows: gets the name row, then `$I30` (key order); keys and values point
 *	into @buf
 * @buf: storage of 2 x REFS_WREC_ROWBUF bytes
 *
 * On 3.1 and 3.2 these rows live in a leaf page of the directory's own
 * table below the record (F-WR-131 W-2b: the 100-byte 0x38 name row of
 * F-WR-110 and 3.4's 148-byte `$I30` row); refs_wrec_new_dir() then gives
 * the record without them and the caller inserts them through the tree
 * writer (refs_wns_mkdir()).
 *
 * Return: 0, -EINVAL, -EOPNOTSUPP for another version, or the builders'
 * errors.
 */
int refs_wrec_dir_rows(const struct refs_vbr *v, const struct refs_wrec_new *in,
		       struct refs_row *rows, u8 *buf)
{
	const struct refs_wns_policy *pol;
	struct refs_wrec_n38 n38 = {};
	u8 si[REFS_WREC_SI_LEN];
	u32 attr = 0;
	int ret;

	if (!in || !rows || !buf || !in->name)
		return -EINVAL;
	ret = wr_policy(v, &pol);
	if (!ret)
		ret = dir_si(v, pol, in, si, &attr);
	if (ret)
		return ret;
	n38.time = in->time;
	n38.attr = attr | REFS_WREC_ATTR_DIR_FORM;
	n38.val_len = refs_wrec_n38_len(in->name_units);
	n38.word3 = refs_wrec_n38_word3(v);
	ret = refs_wrec_name_row(refs_wver_key(v), in->parent, in->name,
				 in->name_units, &n38, &rows[0], buf,
				 REFS_WREC_ROWBUF);
	if (!ret)
		ret = refs_wrec_i30_row(refs_wver_key(v), &rows[1],
					buf + REFS_WREC_ROWBUF,
					REFS_WREC_ROWBUF);
	return ret;
}

/**
 * refs_wrec_new_dir() - the own record of a new directory (FR-015, FR-016)
 * @v: geometry of the volume
 * @in: holder (the new object ID), parent, time, the parent's attributes
 *	and flags, security reference, the name
 * @out: gets the record
 * @max: room in @out (REFS_WREC_MAX)
 * @len: set to its length: 400 (3.1, 3.2), 640 (3.4, 3.7), fit to size
 *	(3.14)
 *
 * Standard information: four equal times, the inherited attributes
 * (0x2000, 0x8000) and on 3.1 to 3.7 0x10000000 (F-WR-043 corrected
 * 2026-12-06: written at mkdir, 3.14 never; F-WR-131 W-2b on 3.1 and
 * 3.2), on 3.14 +0x24 0x2 when the parent is case-sensitive, the
 * security reference, +0x58 1 on 3.1 to 3.7 (0 on 3.14, F-REC-022; the
 * folder's next file number, F-WR-131), link count 1. Rows: the name
 * row, then `$I30` (key order, refs_wrec_dir_rows()); on 3.1 and 3.2 none
 * (they go to the record's leaf page, F-WR-131 W-2b).
 *
 * Return: 0, -EINVAL, -EOPNOTSUPP for other versions, -ENOMEM, or the
 * builders' errors.
 */
int refs_wrec_new_dir(const struct refs_vbr *v, const struct refs_wrec_new *in,
		      u8 *out, u32 max, u32 *len)
{
	const struct refs_wns_policy *pol;
	struct refs_row rows[2];
	u8 si[REFS_WREC_SI_LEN];
	u32 attr = 0, n = 2;
	u8 *buf;
	int ret;

	if (!in || !out || !len || !in->name)
		return -EINVAL;
	ret = wr_policy(v, &pol);
	if (!ret)
		ret = dir_si(v, pol, in, si, &attr);
	if (ret)
		return ret;
	buf = refs_alloc(2 * REFS_WREC_ROWBUF);
	if (!buf)
		return -ENOMEM;
	if (refs_wver_rf31(refs_wver_key(v)))
		n = 0;
	else
		ret = refs_wrec_dir_rows(v, in, rows, buf);
	if (!ret)
		ret = refs_wrec_build(v, in->holder, pol->dir_schema, 0, si,
				      rows, n, out, max, len);
	refs_free(buf);
	if (!ret && pol->dir_rec_len && *len != pol->dir_rec_len)
		ret = -EINVAL;
	return ret;
}
