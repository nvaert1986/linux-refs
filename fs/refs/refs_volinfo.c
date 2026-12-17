// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_volinfo.c - two read-only views of system tables for 1.6:
 * - the volume label (spec 095): the value of the row with key 0x510 in
 *   object 0x500, or its copy 0x501, UTF-16LE without a terminator, empty
 *   without a label (F-WR-069, F-WR-072);
 * - security descriptors (spec 096): object 0x530 holds one row per
 *   distinct descriptor, key u32 row length, u32 0, u32 index, u32 hash,
 *   value u32 hash, u32 index, u32 row length (this 12-byte header
 *   included), then the self-relative descriptor (F-WR-044); a record
 *   names its row by hash and index at standard information +0x28
 *   (F-REC-016).
 * Both are verified on ReFS 3.4, 3.7 and 3.14 only; elsewhere they are
 * not offered. Nothing here is used to read file data. Callers hold the
 * volume lock, as for every core call.
 */
#include "refs_btree.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_util.h"
#include "refs_volinfo.h"
#include "refs_volume.h"

#define VI_VOLINFO	0x500	/* F-WR-069: two copies, 0x500 and 0x501 */
#define VI_LABEL_KEY	0x510	/* F-WR-072 */
#define VI_SECURITY	0x530	/* F-WR-044 */
#define SD_KEY_SIZE	16
#define SD_HDR_SIZE	12
#define SD_MIN		20	/* a self-relative descriptor's header */
#define SD_SELF_REL	0x8000	/* control bit: self-relative */

static int vi_bad(const char *what)
{
	refs_err_ratelimited("volume information: %s", what);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_volinfo_known() - whether the label and the descriptors can be read
 * @vol: the volume
 *
 * Return: true on ReFS 3.4, 3.7 and 3.14 (F-WR-044, F-WR-069, F-WR-072).
 */
bool refs_volinfo_known(const struct refs_volume *vol)
{
	const struct refs_vbr *v = &vol->vbr;

	return !v->v1x && v->major == 3 &&
	       (v->minor == 4 || v->minor == 7 || v->minor == 14);
}

/* the rows of system object @id, in turn */
static int vi_iter(struct refs_volume *vol, u64 id, refs_row_fn fn,
		   void *ctx)
{
	struct refs_object o;
	struct refs_tree t = {};
	int ret;

	ret = refs_obj_lookup(vol, id, &o);
	if (ret)
		return ret;
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &o.root;
	t.table_id = id;
	return refs_tree_iter(&t, fn, ctx, NULL);
}

struct label_ctx {
	u8 *utf16;
	u32 units;
	bool found;
	int err;
};

static int label_row(void *ctx, const struct refs_row *row)
{
	struct label_ctx *l = ctx;

	if (row->key_len != 8 || refs_le64(row->key) != VI_LABEL_KEY)
		return 0;
	if (row->val_len % 2 || row->val_len > 2 * REFS_LABEL_MAX_UNITS) {
		l->err = vi_bad("label length");
		return l->err;
	}
	memcpy(l->utf16, row->val, row->val_len);
	l->units = row->val_len / 2;
	l->found = true;
	return REFS_ITER_STOP;
}

/* The label row of objects 0x500 and 0x501, whatever the version */
static int label_read(struct refs_volume *vol, u8 *utf16, u32 *units)
{
	struct label_ctx l = { .utf16 = utf16 };
	int ret, c;

	for (c = 0; c < 2; c++) {
		l.found = false;
		l.err = 0;
		ret = vi_iter(vol, VI_VOLINFO + c, label_row, &l);
		if (l.err)
			ret = l.err;
		if (!ret && l.found) {
			*units = l.units;
			return 0;
		}
		if (!ret)
			ret = -ENOENT;
	}
	return ret;
}

/**
 * refs_volume_label() - the volume label
 * @vol: the volume
 * @utf16: REFS_LABEL_MAX_UNITS code units of room, filled with the label
 * @units: set to its length in code units (0: no label)
 *
 * The second copy (0x501) is read when the first cannot be.
 *
 * Return: 0, -EOPNOTSUPP on a version without verified facts, -ENOENT
 * without a label row, or a negative errno.
 */
int refs_volume_label(struct refs_volume *vol, u8 *utf16, u32 *units)
{
	*units = 0;
	if (!refs_volinfo_known(vol))
		return -EOPNOTSUPP;
	return label_read(vol, utf16, units);
}

/**
 * refs_volume_label_old() - the volume label, also on 3.1 to 3.3
 * @vol: the volume
 * @utf16: REFS_LABEL_MAX_UNITS code units of room, filled with the label
 * @units: set to its length in code units (0: no label)
 *
 * As refs_volume_label(); on 3.1, 3.2 and 3.3 row 0x510 holds the label as
 * on 3.4 (F-WR-127, V). For refs-upgrade's test marker (spec 048); the
 * readers keep refs_volume_label().
 *
 * Return: as refs_volume_label().
 */
int refs_volume_label_old(struct refs_volume *vol, u8 *utf16, u32 *units)
{
	const struct refs_vbr *v = &vol->vbr;

	*units = 0;
	if (!refs_volinfo_known(vol) &&
	    (v->v1x || v->major != 3 || v->minor < 1 || v->minor > 3))
		return -EOPNOTSUPP;
	return label_read(vol, utf16, units);
}

struct sd_ctx {
	u32 hash;
	u32 index;
	u8 *buf;
	u32 cap;
	u32 len;
	bool found;
	int err;
};

static int sd_row(void *ctx, const struct refs_row *row)
{
	struct sd_ctx *c = ctx;
	const u8 *v = row->val, *sd;
	u32 len;

	if (row->key_len != SD_KEY_SIZE || refs_le32(row->key + 4)) {
		c->err = vi_bad("security row key");
		return c->err;
	}
	if (refs_le32(row->key + 8) != c->index ||
	    refs_le32(row->key + 12) != c->hash)
		return 0;
	/* the value repeats hash and index and gives its own length */
	if (row->val_len < SD_HDR_SIZE + SD_MIN ||
	    refs_le32(v) != c->hash || refs_le32(v + 4) != c->index ||
	    refs_le32(v + 8) != row->val_len) {
		c->err = vi_bad("security row value");
		return c->err;
	}
	sd = v + SD_HDR_SIZE;
	len = row->val_len - SD_HDR_SIZE;
	/* revision 1, self-relative (F-WR-044) */
	if (sd[0] != 1 || !(refs_le16(sd + 2) & SD_SELF_REL) ||
	    len > REFS_SD_MAX) {
		c->err = vi_bad("security descriptor form");
		return c->err;
	}
	c->len = len;
	c->found = true;
	if (c->buf && len <= c->cap)
		memcpy(c->buf, sd, len);
	return REFS_ITER_STOP;
}

/**
 * refs_security_get() - the self-relative security descriptor of a record
 * @vol: the volume
 * @hash: the record's descriptor hash (struct refs_record.sec_hash)
 * @index: its index (sec_index)
 * @buf: filled with the descriptor when it fits; may be NULL
 * @cap: room in @buf
 * @len: set to the descriptor's length
 *
 * The table's keys start with the row length, which the record does not
 * give, so the (small) table is walked.
 *
 * Return: 0 (with -ERANGE semantics left to the caller: *@len > @cap means
 * nothing was copied), -EOPNOTSUPP on a version without verified facts,
 * -ENODATA for a record without a reference or a row that is not there,
 * or a negative errno.
 */
int refs_security_get(struct refs_volume *vol, u32 hash, u32 index, u8 *buf,
		      u32 cap, u32 *len)
{
	struct sd_ctx c = { .hash = hash, .index = index, .buf = buf,
			    .cap = cap };
	int ret;

	*len = 0;
	if (!refs_volinfo_known(vol))
		return -EOPNOTSUPP;
	if (!hash && !index)	/* the system file of F-REC-016 */
		return -ENODATA;
	ret = vi_iter(vol, VI_SECURITY, sd_row, &c);
	if (c.err)
		return c.err;
	if (ret)
		return ret;
	if (!c.found)
		return -ENODATA;
	*len = c.len;
	return 0;
}
