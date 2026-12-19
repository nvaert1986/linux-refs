// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wea.c - the EA list of the writer (spec 050 T004 to T007): the
 * name a call stores, the list as Windows changes it, the 0xD0 and 0xE0
 * data and their rows. Pure functions on memory; the record side (the old
 * rows, the standard information, the journal) is refs_wns_ea_set().
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed (V unless marked):
 *  - names (F-FEAT-070): 1 to 254 bytes, ASCII a to z upper-cased, other
 *    bytes stored as given (a space kept); names compare case-insensitively
 *    (F-FEAT-056, D). Which other bytes Windows accepts is gap E-1: the
 *    writer takes printable ASCII (0x20 to 0x7E) only (spec 050 FR-006);
 *  - order (F-WR-080): a new EA is appended; a changed one (same or other
 *    value length) is taken out and appended; a zero-length value deletes;
 *  - flags (F-FEAT-056): 0 or 0x80; a new EA gets 0, a changed one keeps
 *    its own (spec 050 FR-011, ours: Linux cannot pass FILE_NEED_EA);
 *  - the packed size (F-FEAT-055) is the sum of 4 + n + 1 + v over the
 *    entries; a change past 0xFFFB is refused (F-FEAT-057, D bound,
 *    V probes);
 *  - the 0xE0 data (F-FEAT-056): per entry u32 its own length padded to 4
 *    (on every entry, the last too), u8 flags, u8 n, u16 v, the name, one
 *    zero byte, the value, zero padding;
 *  - the 0xD0 data (F-FEAT-055): u16 packed size, u16 entries with flag
 *    0x80, u32 the 0xE0 data length;
 *  - rows (F-FEAT-054): resident, key prefix u32 total value length and
 *    u32 offset of the part, then the compact composite key (u16 1,
 *    u16 0x8000, u16 type, u16 0); each value is the 12-byte header (u32 0,
 *    u32 data length, u32 0x0C) and the data, cut by the chunk rule of
 *    resident named streams (F-STRM-007, F-WR-030; refs_wres_part_len()).
 *
 * The padding (F-FEAT-054, spec 050 gap E-5 answered 2026-12-11, V): the
 * 0xE0 value holds the data zero-padded to a multiple of 8 bytes, which
 * the header's data length does not count; Windows writes that form and
 * also accepts the data unpadded. refs_wea_pad is 8 (Windows' form); the
 * tests and test tools may set 1 to write the unpadded form.
 */
#include "refs_ea.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wea.h"
#include "refs_wres.h"

#define WEA_ENT_HDR	8	/* F-FEAT-056 */
#define WEA_PREFIX	8	/* u32 total, u32 offset (F-STRM-007) */
#define WEA_KEY		8	/* u16 1, u16 0x8000, u16 type, u16 0 */
#define WEA_KEY_LEN	(WEA_PREFIX + WEA_KEY)

int refs_wea_pad = 8;

static u8 wea_upper(u8 c)
{
	return c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c;
}

/**
 * refs_wea_name() - the name an EA is stored under (FR-006)
 * @name: the name as given
 * @len: its length
 * @out: REFS_WEA_NAME_MAX bytes: the stored name
 *
 * Return: 0; -EINVAL for an empty name or a byte outside printable ASCII
 * (gap E-1); -ERANGE for a name longer than 254 bytes.
 */
int refs_wea_name(const u8 *name, u32 len, u8 *out)
{
	u32 i;

	if (!name || !out || !len)
		return -EINVAL;
	if (len > REFS_WEA_NAME_MAX)
		return -ERANGE;
	for (i = 0; i < len; i++) {
		if (name[i] < 0x20 || name[i] > 0x7E)
			return -EINVAL;
		out[i] = wea_upper(name[i]);
	}
	return 0;
}

static bool wea_same(const struct refs_wea_ent *e, const u8 *name, u8 nlen)
{
	u32 i;

	if (e->nlen != nlen)
		return false;
	for (i = 0; i < nlen; i++)
		if (wea_upper(e->buf[i]) != wea_upper(name[i]))
			return false;
	return true;
}

static u32 wea_ent_packed(u32 nlen, u32 vlen)
{
	return 4 + nlen + 1 + vlen;	/* F-FEAT-055 */
}

static u32 wea_ent_len(u32 nlen, u32 vlen)
{
	return (WEA_ENT_HDR + nlen + 1 + vlen + 3) & ~3U;
}

static int wea_room(struct refs_wea_list *l)
{
	struct refs_wea_ent *e;
	u32 cap;

	if (l->n < l->cap)
		return 0;
	cap = l->cap ? 2 * l->cap : 8;
	e = refs_zalloc(cap * sizeof(*e));
	if (!e)
		return -ENOMEM;
	if (l->n)
		memcpy(e, l->e, l->n * sizeof(*e));
	refs_free(l->e);
	l->e = e;
	l->cap = cap;
	return 0;
}

static int wea_append(struct refs_wea_list *l, u8 flags, const u8 *name,
		      u8 nlen, const u8 *val, u16 vlen)
{
	struct refs_wea_ent *e;
	int ret = wea_room(l);

	if (ret)
		return ret;
	e = &l->e[l->n];
	e->buf = refs_alloc((u32)nlen + vlen);
	if (!e->buf)
		return -ENOMEM;
	memcpy(e->buf, name, nlen);
	memcpy(e->buf + nlen, val, vlen);
	e->flags = flags;
	e->nlen = nlen;
	e->vlen = vlen;
	l->n++;
	return 0;
}

/**
 * refs_wea_free() - release a list
 * @l: the list (emptied)
 */
void refs_wea_free(struct refs_wea_list *l)
{
	u32 i;

	for (i = 0; i < l->n; i++)
		refs_free(l->e[i].buf);
	refs_free(l->e);
	memset(l, 0, sizeof(*l));
}

/**
 * refs_wea_load() - a list from the reader's parsed set (refs_ea_parse())
 * @l: the list, empty
 * @set: the entry's EAs as the reader checked them (F-FEAT-057), or an
 *	empty set
 *
 * Return: 0 or -ENOMEM (the list is emptied).
 */
int refs_wea_load(struct refs_wea_list *l, const struct refs_ea_set *set)
{
	u32 i;
	int ret = 0;

	memset(l, 0, sizeof(*l));
	for (i = 0; !ret && i < set->n; i++) {
		const struct refs_ea *e = &set->e[i];

		ret = wea_append(l, e->flags, e->name, e->name_len, e->val,
				 e->val_len);
	}
	if (ret)
		refs_wea_free(l);
	return ret;
}

/**
 * refs_wea_packed() - the packed EA size of a list (F-FEAT-055)
 * @l: the list
 *
 * Return: the sum of 4 + n + 1 + v over the entries.
 */
u32 refs_wea_packed(const struct refs_wea_list *l)
{
	u32 i, p = 0;

	for (i = 0; i < l->n; i++)
		p += wea_ent_packed(l->e[i].nlen, l->e[i].vlen);
	return p;
}

/**
 * refs_wea_list_len() - the 0xE0 data length of a list (F-FEAT-056)
 * @l: the list
 *
 * Return: the sum of the padded entry lengths.
 */
u32 refs_wea_list_len(const struct refs_wea_list *l)
{
	u32 i, n = 0;

	for (i = 0; i < l->n; i++)
		n += wea_ent_len(l->e[i].nlen, l->e[i].vlen);
	return n;
}

/**
 * refs_wea_apply() - one set or remove of a call (FR-004, FR-007, FR-010,
 *	FR-011)
 * @l: the list, changed only on success
 * @name: the stored name (refs_wea_name())
 * @nlen: its length, 1 to 254
 * @val: the value, NULL or @vlen 0 to remove
 * @vlen: its length
 * @xflags: REFS_WEA_CREATE, REFS_WEA_REPLACE
 *
 * A hit (case-insensitive) is taken out and appended with its own flag; a
 * miss is appended with flag 0; @vlen 0 deletes.
 *
 * Return: 0; -EINVAL (bad arguments, an empty value with
 * REFS_WEA_CREATE); -EEXIST (REFS_WEA_CREATE on an existing name);
 * -ENODATA (REFS_WEA_REPLACE or a remove of a missing name); -E2BIG
 * (value above 65,535 bytes or a packed size above 0xFFFB); -ENOMEM.
 */
int refs_wea_apply(struct refs_wea_list *l, const u8 *name, u8 nlen,
		   const u8 *val, u32 vlen, unsigned int xflags)
{
	u32 i, hit = l->n, packed;
	bool found;
	u8 flags = 0;
	int ret;

	if (!name || !nlen || nlen > REFS_WEA_NAME_MAX || (vlen && !val) ||
	    (xflags & ~(REFS_WEA_CREATE | REFS_WEA_REPLACE)))
		return -EINVAL;
	if (!vlen && (xflags & REFS_WEA_CREATE))
		return -EINVAL;
	if (vlen > REFS_WEA_VAL_MAX)
		return -E2BIG;
	for (i = 0; i < l->n; i++)
		if (wea_same(&l->e[i], name, nlen)) {
			hit = i;
			break;
		}
	found = hit < l->n;
	if (found && (xflags & REFS_WEA_CREATE))
		return -EEXIST;
	if (!found && (!vlen || (xflags & REFS_WEA_REPLACE)))
		return -ENODATA;
	packed = refs_wea_packed(l);
	if (found) {
		flags = l->e[hit].flags;
		packed -= wea_ent_packed(l->e[hit].nlen, l->e[hit].vlen);
	}
	if (vlen)
		packed += wea_ent_packed(nlen, vlen);
	if (packed > REFS_EA_PACKED_MAX)
		return -E2BIG;
	if (vlen) {
		/* the new entry first: an -ENOMEM leaves the list as it was */
		ret = wea_append(l, flags, name, nlen, val, vlen);
		if (ret)
			return ret;
	}
	if (found) {
		refs_free(l->e[hit].buf);
		memmove(&l->e[hit], &l->e[hit + 1],
			(l->n - hit - 1) * sizeof(l->e[0]));
		l->n--;
	}
	return 0;
}

/**
 * refs_wea_lx_dev() - the EAs WSL gives a device node (F-FEAT-058,
 *	F-WR-134 R-3, R-8)
 * @l: an empty list; gets $LXUID, $LXGID, $LXMOD and $LXDEV in WSL's
 *	order, each with flag 0 (packed size 0x40)
 * @uid: $LXUID
 * @gid: $LXGID
 * @mode: $LXMOD, the full st_mode
 * @major: $LXDEV, first u32
 * @minor: $LXDEV, second u32
 *
 * Return: 0; -EINVAL for a list that is not empty; -ENOMEM (the list is
 * released).
 */
int refs_wea_lx_dev(struct refs_wea_list *l, u32 uid, u32 gid, u32 mode,
		    u32 major, u32 minor)
{
	static const char * const names[] = {
		"$LXUID", "$LXGID", "$LXMOD", "$LXDEV"
	};
	u8 val[4][8];
	u32 i;
	int ret = 0;

	if (!l || l->n)
		return -EINVAL;
	refs_put_le32(val[0], uid);
	refs_put_le32(val[1], gid);
	refs_put_le32(val[2], mode);
	refs_put_le32(val[3], major);
	refs_put_le32(val[3] + 4, minor);
	for (i = 0; !ret && i < ARRAY_SIZE(names); i++)
		ret = refs_wea_apply(l, (const u8 *)names[i], 6, val[i],
				     i == 3 ? 8 : 4, REFS_WEA_CREATE);
	if (ret)
		refs_wea_free(l);
	return ret;
}

/**
 * refs_wea_encode() - the 0xD0 and 0xE0 data of a list (FR-009, FR-012)
 * @l: the list, not empty
 * @info: REFS_WEA_INFO_LEN bytes: the 0xD0 data
 * @list: the 0xE0 data
 * @max: room in @list
 * @len: set to the 0xE0 data length
 *
 * Return: 0; -EINVAL for an empty list or a packed size above 0xFFFB;
 * -ENOSPC when @list is too small.
 */
int refs_wea_encode(const struct refs_wea_list *l, u8 *info, u8 *list,
		    u32 max, u32 *len)
{
	u32 i, pos = 0, need = 0, packed = refs_wea_packed(l);
	u32 total = refs_wea_list_len(l);

	if (!l->n || packed > REFS_EA_PACKED_MAX)
		return -EINVAL;
	if (total > max)
		return -ENOSPC;
	for (i = 0; i < l->n; i++) {
		const struct refs_wea_ent *e = &l->e[i];
		u32 el = wea_ent_len(e->nlen, e->vlen);
		u8 *p = list + pos;

		memset(p, 0, el);
		refs_put_le32(p, el);
		p[4] = e->flags;
		p[5] = e->nlen;
		refs_put_le16(p + 6, e->vlen);
		memcpy(p + WEA_ENT_HDR, e->buf, e->nlen);
		memcpy(p + WEA_ENT_HDR + e->nlen + 1, e->buf + e->nlen,
		       e->vlen);
		if (e->flags & REFS_EA_FLAG_NEED)
			need++;
		pos += el;
	}
	refs_put_le16(info, (u16)packed);
	refs_put_le16(info + 2, (u16)need);
	refs_put_le32(info + 4, total);
	*len = total;
	return 0;
}

/*
 * The rows of one value of attribute @type: the header, @data and @tail
 * zero bytes
 */
static void wea_value_rows(u16 type, const u8 *data, u32 dlen, u32 tail,
			   u32 part, struct refs_row *rows, u32 *n, u8 *buf,
			   u32 *at)
{
	u32 vlen = REFS_WEA_HDR + dlen + tail, off;
	u8 *val = buf + *at, *k;

	refs_put_le32(val, 0);
	refs_put_le32(val + 4, dlen);
	refs_put_le32(val + 8, REFS_WEA_HDR);
	memcpy(val + REFS_WEA_HDR, data, dlen);
	memset(val + REFS_WEA_HDR + dlen, 0, tail);
	*at += vlen;
	for (off = 0; off < vlen; off += part) {
		k = buf + *at;
		refs_put_le32(k, vlen);		/* total (F-STRM-007) */
		refs_put_le32(k + 4, off);	/* this part's offset */
		refs_put_le16(k + 8, 1);	/* compact, one sub-key */
		refs_put_le16(k + 10, 0x8000);
		refs_put_le16(k + 12, type);
		refs_put_le16(k + 14, 0);
		*at += WEA_KEY_LEN;
		rows[(*n)++] = (struct refs_row){
			.key = k, .key_len = WEA_KEY_LEN, .val = val + off,
			.val_len = vlen - off < part ? vlen - off : part };
	}
}

/**
 * refs_wea_tail() - the padding bytes after the 0xE0 data (F-FEAT-054)
 * @llen: the 0xE0 data length
 * @pad: the multiple the data is padded to (1 or 8; refs_wea_pad)
 *
 * Return: the zero bytes that follow the data in the value.
 */
u32 refs_wea_tail(u32 llen, int pad)
{
	if (pad <= 1)
		return 0;
	return ((llen + (u32)pad - 1) / (u32)pad) * (u32)pad - llen;
}

/**
 * refs_wea_rows_buf() - what refs_wea_rows() needs
 * @v: geometry of the volume
 * @llen: the 0xE0 data length
 * @tail: the bytes after it (refs_wea_tail(), F-FEAT-054)
 * @rows: set to the number of rows
 *
 * Return: the bytes of the buffer.
 */
u32 refs_wea_rows_buf(const struct refs_vbr *v, u32 llen, u32 tail,
		      u32 *rows)
{
	u32 part = refs_wres_part_len(v, WEA_KEY);
	u32 lv = REFS_WEA_HDR + llen + tail;
	u32 iv = REFS_WEA_HDR + REFS_WEA_INFO_LEN;
	u32 n = (lv + part - 1) / part + (iv + part - 1) / part;

	*rows = n;
	return lv + iv + n * WEA_KEY_LEN;
}

/**
 * refs_wea_rows() - the 0xD0 and 0xE0 rows of an encoded list (FR-013)
 * @v: geometry of the volume
 * @info: the 0xD0 data (REFS_WEA_INFO_LEN bytes)
 * @list: the 0xE0 data
 * @llen: its length
 * @tail: zero bytes after the 0xE0 data in its value (F-FEAT-054)
 * @rows: gets the rows: the 0xD0 row, then the 0xE0 parts by offset
 * @max: room in @rows
 * @n: set to the rows
 * @buf: storage for the values and the keys (refs_wea_rows_buf())
 * @buflen: its size
 *
 * Return: 0; -EINVAL; -ENOSPC when @rows or @buf is too small.
 */
int refs_wea_rows(const struct refs_vbr *v, const u8 *info, const u8 *list,
		  u32 llen, u32 tail, struct refs_row *rows, u32 max, u32 *n,
		  u8 *buf, u32 buflen)
{
	u32 part, need, nr, at = 0;

	if (!v || !info || !list || !llen || !rows || !n || !buf || tail > 8)
		return -EINVAL;
	part = refs_wres_part_len(v, WEA_KEY);
	if (part < 64)
		return -EINVAL;
	need = refs_wea_rows_buf(v, llen, tail, &nr);
	if (nr > max || need > buflen)
		return -ENOSPC;
	*n = 0;
	wea_value_rows(REFS_ATTR_EA_INFO, info, REFS_WEA_INFO_LEN, 0, part,
		       rows, n, buf, &at);
	wea_value_rows(REFS_ATTR_EA_LIST, list, llen, tail, part, rows, n, buf,
		       &at);
	return 0;
}

/**
 * refs_wea_ref_ok() - may a file's reference row take an EA change
 * @row: the row's value as found (a sub-type 2 reference, F-NS-017)
 * @len: its length
 * @packed: the file's packed EA size after the change, 0 for none
 *
 * Q-117 E-4 (V): every reference row of a file with EAs holds the packed
 * EA size at u16 +0x48, the same on all its names, and +0x4C to +0x53
 * are 0; the u16 at +0x4A is set by Windows with the first EA, to a value
 * whose meaning is open. So a change keeps +0x4A as found and is allowed
 * only where the file had EAs before and keeps some.
 *
 * Return: 0; -EOPNOTSUPP for a row without the EA bytes (the 72-byte old
 * form), a first EA (+0x48 was 0) and the removal of the last one.
 */
int refs_wea_ref_ok(const u8 *row, u32 len, u32 packed)
{
	if (!row || len < REFS_WEA_REF_END || packed > 0xFFFF)
		return -EOPNOTSUPP;
	if (!refs_le16(row + REFS_WEA_REF_SIZE) != !packed)
		return -EOPNOTSUPP;
	return 0;
}
