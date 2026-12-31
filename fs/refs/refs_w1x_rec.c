// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_rec.c - new records of ReFS 1.1 and 1.2 (spec 057 T051).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed, all V: the empty file record byte by byte (F-V1X-046 (a)),
 * the empty directory record the same (F-V1X-050),
 * its second index root (F-V1X-051), row flag 0x8 on the row of the embedded
 * stream table (F-V1X-053), the inherited attribute 0x2000 (F-WR-063,
 * F-V1X-060).
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_w1x_own.h"
#include "refs_w1x_rec.h"
#include "refs_wbulk.h"
#include "refs_wpage.h"
#include "refs_wrec.h"
#include "refs_wver.h"

#define FILE_SCHEMA	0x110
#define STREAM_SCHEMA	0x120
/* The data row's key: u32 value length, u32 0, u32 attribute, u16 0 */
#define DATA_KEY_LEN	14
/* Summary flags +0x00: 1 on every stream, 0x80000000 is sparse */
#define SUM_PLAIN	1

/* The attribute with a folder's name and parent (F-V1X-050) */
#define N38_TYPE	0x38
#define N38_KEY_LEN	14

/* The folder's index attribute: the same bytes in every folder */
#define I30_TYPE	0x90
#define I30_KEY_LEN	20
#define I30_VAL_LEN	0x94

/* Off the stack: both roots and what is written into them */
struct file_parts {
	struct refs_w1x_own own;
	u8 si[REFS_REC_IHDR_OFF - REFS_WREC_SI0];
	u8 sum[0x60];
	u8 stream[REFS_W1X_STREAM_LEN];
	u8 key[DATA_KEY_LEN];
};

/*
 * The table-specific area of a record is its standard information, at the
 * offset refs_wrec_poke_si() counts from the start of the record
 */
static void si_put(u8 vkey, u8 *si, enum refs_wrec_field f, u64 value)
{
	refs_wrec_poke_si(vkey, si - REFS_WREC_SI0, f, value);
}

/**
 * refs_w1x_rec_file() - the record of a new empty file on 1.1 and 1.2
 * @v: geometry of the volume
 * @in: @holder the folder's object ID, @number the file number, @time,
 *	@parent_attr the folder's attributes, @sd_hash and @sd_index the key of
 *	the descriptor's row in object 0x530; the rest is not used
 * @out: gets the record
 * @max: room in @out
 * @len: set to REFS_W1X_REC_LEN
 *
 * The folder and the number are also the file's identity, for ever: a file
 * that moves keeps both (F-V1X-053). USN and journal ID are 0. In a folder with
 * integrity both roots say that the data has checksums (F-V1X-052 (a)).
 *
 * Return: 0; -EINVAL for a number, folder or security reference no file has;
 * -EOPNOTSUPP for another version; -ENOSPC when @max is too small; -ENOMEM.
 */
int refs_w1x_rec_file(const struct refs_vbr *v, const struct refs_wrec_new *in,
		      u8 *out, u32 max, u32 *len)
{
	struct refs_wbulk st = { .v = v, .schema = STREAM_SCHEMA };
	struct refs_wbulk rec = { .v = v, .schema = FILE_SCHEMA };
	struct file_parts *p;
	struct refs_row row = {};
	u8 vkey;
	u32 attr, i;
	int ret;

	if (!v || !in || !out || !len)
		return -EINVAL;
	vkey = refs_wver_key(v);
	if (!refs_wver_rf1x(vkey))
		return -EOPNOTSUPP;
	if (!in->holder || !in->number || !in->sd_hash ||
	    !in->sd_index)
		return -EINVAL;
	attr = refs_wrec_inherit(in->parent_attr, false);
	if (attr & REFS_WREC_ATTR_INTEGRITY) {
		st.root16 = REFS_V1X_INTEGRITY_CRC64;
		rec.root16 = REFS_V1X_INTEGRITY_CRC64;
	}
	p = refs_zalloc(sizeof(*p));
	if (!p)
		return -ENOMEM;

	refs_put_le32(p->sum, SUM_PLAIN);
	st.tsa = p->sum;
	st.tsa_len = sizeof(p->sum);
	ret = refs_wbulk_embedded(&st, NULL, 0, p->stream, sizeof(p->stream),
				  &row.val_len);
	if (ret)
		goto out;
	refs_put_le32(p->key, row.val_len);
	refs_put_le32(p->key + 8, REFS_ATTR_NORMAL);
	row.key = p->key;
	row.key_len = DATA_KEY_LEN;
	row.val = p->stream;
	row.flags = REFS_V1X_ROW_FLAG_EMBEDDED;

	for (i = 0; i < 4; i++)
		si_put(vkey, p->si, REFS_WREC_F_CTIME + i, in->time);
	si_put(vkey, p->si, REFS_WREC_F_ATTR, attr);
	si_put(vkey, p->si, REFS_WREC_F_HOME, in->holder);
	si_put(vkey, p->si, REFS_WREC_F_NUMBER, in->number);
	si_put(vkey, p->si, REFS_WREC_F_SEC,
	       (u64)in->sd_index << 32 | in->sd_hash);
	si_put(vkey, p->si, REFS_WREC_F_LINKS, 1);
	ret = refs_w1x_own_init(&p->own, REFS_W1X_REC_LEN - REFS_W1X_REC_OWN);
	if (ret)
		goto out;
	rec.tsa = p->si;
	rec.tsa_len = sizeof(p->si);
	rec.own = &p->own;
	ret = refs_wbulk_embedded(&rec, &row, 1, out, max, len);
out:
	refs_w1x_own_release(&p->own);
	refs_free(p);
	return ret;
}

/**
 * refs_w1x_rec_name() - the 0x38 row of a folder's record (F-V1X-050)
 * @v: geometry of the volume
 * @parent: the parent's object ID
 * @name: the folder's name, UTF-16LE
 * @units: its length
 * @times: four times, as stored
 * @attr: attributes, those of the reference row (F-V1X-060)
 * @tag: reparse tag or 0
 * @row: set to the row, in @buf
 * @buf: room for key and value
 * @buflen: its length, REFS_WREC_ROWBUF is enough for every name
 *
 * The parent is where 3.4 has a file number, so its row is another one.
 *
 * Return: 0; -EINVAL for a name no folder has; -EOPNOTSUPP for another
 * version; -ENOSPC when @buflen is too small.
 */
int refs_w1x_rec_name(const struct refs_vbr *v, u64 parent, const u8 *name,
		      u16 units, const u8 *times, u32 attr, u32 tag,
		      struct refs_row *row, u8 *buf, u32 buflen)
{
	u32 nb = 2U * units, vlen = refs_wrec_n38_len(units);
	u8 *d = buf + N38_KEY_LEN + 2;

	if (!v || !name || !units || units > 255 || !times || !row || !buf)
		return -EINVAL;
	if (!refs_wver_rf1x(refs_wver_key(v)))
		return -EOPNOTSUPP;
	if (buflen < N38_KEY_LEN + 2 + vlen)
		return -ENOSPC;
	memset(buf, 0, N38_KEY_LEN + 2 + vlen);
	refs_put_le64(buf, vlen);
	refs_put_le32(buf + 8, N38_TYPE);
	refs_put_le32(d + 0x04, 0x52 + nb);
	refs_put_le16(d + 0x08, 0xC);
	refs_put_le16(d + 0x0A, 1);
	refs_put_le64(d + 0x0C, parent);
	memcpy(d + 0x1C, times, 32);
	refs_put_le32(d + 0x4C, attr);
	refs_put_le32(d + 0x50, tag);
	refs_put_le16(d + 0x54, units);
	refs_put_le16(d + 0x5A, 0x30);
	refs_put_le16(d + 0x5C, 2);
	memcpy(d + 0x5E, name, nb);
	*row = (struct refs_row){ .key = buf, .key_len = N38_KEY_LEN, .val = d,
				  .val_len = vlen };
	return 0;
}

/* The `$I30` row (F-V1X-050) into @buf */
static void i30_row(struct refs_row *row, u8 *buf)
{
	static const u32 words[] = {
		0, 0x80, 0xC, 0x30, 0x10240, 0x16, 0x10, 0x70, 0x70 };
	static const u8 name[8] = { '$', 0, 'I', 0, '3', 0, '0', 0 };
	u8 *val = buf + I30_KEY_LEN + 4;
	u32 i;

	refs_put_le64(buf, I30_VAL_LEN);
	refs_put_le32(buf + 8, I30_TYPE);
	memcpy(buf + 12, name, sizeof(name));
	for (i = 0; i < ARRAY_SIZE(words); i++)
		refs_put_le32(val + 4 * i, words[i]);
	*row = (struct refs_row){ .key = buf, .key_len = I30_KEY_LEN,
				  .val = val, .val_len = I30_VAL_LEN };
}

/* Off the stack: the parts of a folder's record */
struct dir_parts {
	u8 si[REFS_REC_IHDR_OFF - REFS_WREC_SI0];
	u8 times[32];
	u8 i30[REFS_WREC_ROWBUF];
	u8 n38[REFS_WREC_ROWBUF];
	struct refs_row row[2];
};

/**
 * refs_w1x_rec_dir() - the record of a new empty folder on 1.1 and 1.2
 * @v: geometry of the volume
 * @in: @holder the folder's own object ID, @parent that of the folder it is
 *	made in, @time, @parent_attr the parent's attributes, @name and
 *	@name_units, @sd_hash and @sd_index as for refs_w1x_rec_file()
 * @out: gets the record
 * @max: room in @out
 * @len: set to REFS_W1X_REC_LEN
 *
 * The `$I30` row lies first, though its key is the second: as Windows writes
 * it (F-V1X-050). Below a folder with integrity it has the attribute; the word
 * is in the root page of its table, not here (F-V1X-052 (a)).
 *
 * Return: 0; -EINVAL for a folder, name or security reference no folder has;
 * -EOPNOTSUPP for another version; -E2BIG for a name whose row does not fit the
 * record (more than 135 units), whose rows go into a page; -ENOSPC when @max is
 * too small; -ENOMEM.
 */
int refs_w1x_rec_dir(const struct refs_vbr *v, const struct refs_wrec_new *in,
		     u8 *out, u32 max, u32 *len)
{
	struct refs_wbulk rec = { .v = v, .schema = FILE_SCHEMA };
	struct dir_parts *p;
	u32 attr, i;
	u8 vkey;
	int ret;

	if (!v || !in || !out || !len)
		return -EINVAL;
	vkey = refs_wver_key(v);
	if (!refs_wver_rf1x(vkey))
		return -EOPNOTSUPP;
	if (!in->holder || !in->parent || !in->sd_hash ||
	    !in->sd_index)
		return -EINVAL;
	attr = refs_wrec_inherit(in->parent_attr, true) | REFS_WREC_ATTR_DIR_FORM;
	if (max < REFS_W1X_REC_LEN)
		return -ENOSPC;
	p = refs_zalloc(sizeof(*p));
	if (!p)
		return -ENOMEM;
	for (i = 0; i < 4; i++) {
		refs_put_le64(p->times + 8 * i, in->time);
		si_put(vkey, p->si, REFS_WREC_F_CTIME + i, in->time);
	}
	si_put(vkey, p->si, REFS_WREC_F_ATTR, attr);
	si_put(vkey, p->si, REFS_WREC_F_HOME, in->holder);
	si_put(vkey, p->si, REFS_WREC_F_SEC,
	       (u64)in->sd_index << 32 | in->sd_hash);
	si_put(vkey, p->si, REFS_WREC_F_COUNTER, 1);
	si_put(vkey, p->si, REFS_WREC_F_LINKS, 1);
	i30_row(&p->row[0], p->i30);
	ret = refs_w1x_rec_name(v, in->parent, in->name, in->name_units,
				p->times, attr, 0, &p->row[1], p->n38,
				sizeof(p->n38));
	if (ret)
		goto out;
	rec.tsa = p->si;
	rec.tsa_len = sizeof(p->si);
	ret = refs_wbulk_embedded(&rec, p->row, 2, out, max, len);
	if (ret == -ENOSPC)
		ret = -E2BIG;
	if (!ret) {
		/* the row of the lower key was added last */
		u8 *kidx = out + REFS_REC_IHDR_OFF +
			   refs_le32(out + REFS_REC_IHDR_OFF + REFS_IHDR_KIDX_START_OFF);
		u32 first = refs_le32(kidx);

		refs_put_le32(kidx, refs_le32(kidx + 4));
		refs_put_le32(kidx + 4, first);
	}
out:
	refs_free(p);
	return ret;
}
