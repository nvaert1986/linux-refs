// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ea.c - extended attributes (spec 015 T001; docs/format/features.md
 * F-FEAT-054 to F-FEAT-058).
 *
 * A file or directory with EAs has two resident attributes in its record:
 * 0xD0, the EA information (packed size, number of entries that need EAs,
 * unpacked size), and 0xE0, the EA list in the layout of
 * FILE_FULL_EA_INFORMATION, split over several rows when it is long (the
 * attribute layer joins them, F-STRM-007). Both values start with a
 * 12-byte header (u32, u32 data length, u32 data offset 0x0C).
 *
 * The checks are the ones the facts ask of a reader (F-FEAT-057): the two
 * attributes agree on the sizes, no entry overruns the list, the packed
 * size stays within 0xFFFB; and an entry's flags are 0 or 0x80, the only
 * values the driver accepts (F-FEAT-056). Bytes the facts only saw as zero
 * (the header's first u32, a name's terminator, the padding) are not
 * checked. A damaged set refuses the EAs of that one file, never its data.
 */
#include "refs_ea.h"
#include "refs_le.h"
#include "refs_util.h"

#define EA_HDR			0x0C	/* value header (F-FEAT-054) */
#define EA_HDR_LEN_OFF		0x04
#define EA_HDR_OFF_OFF		0x08
#define EA_INFO_LEN		8	/* F-FEAT-055 */
#define EA_INFO_PACKED_OFF	0
#define EA_INFO_NEED_OFF	2
#define EA_INFO_UNPACKED_OFF	4
#define EA_ENT_HDR		8	/* F-FEAT-056 */
#define EA_ENT_FLAGS_OFF	4
#define EA_ENT_NLEN_OFF		5
#define EA_ENT_VLEN_OFF		6
/*
 * Upper bound on a list whose packed size is at most 0xFFFB: an entry of
 * the smallest packed size (6) takes at most 12 bytes in the list
 */
#define EA_LIST_MAX		(2 * REFS_EA_PACKED_MAX + 12)

static int ea_bad(const char *what)
{
	refs_err_ratelimited("extended attributes: %s", what);
	return -REFS_EFSCORRUPTED;
}

/* The data of a 0xD0 or 0xE0 value behind its header (F-FEAT-054) */
static int ea_data(const u8 *v, u32 len, const u8 **data, u32 *dlen)
{
	u32 n, off;

	if (len < EA_HDR)
		return ea_bad("value shorter than its header");
	n = refs_le32(v + EA_HDR_LEN_OFF);
	off = refs_le32(v + EA_HDR_OFF_OFF);
	if (off != EA_HDR || !refs_in_bounds(len, off, n))
		return ea_bad("value header");
	*data = v + off;
	*dlen = n;
	return 0;
}

/**
 * refs_ea_sizes() - the two EA sizes of an EA information
 * @info: the whole 0xD0 value
 * @len: its length
 * @packed: result: the packed size
 * @unpacked: result: the length of the list
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_ea_sizes(const u8 *info, u32 len, u16 *packed, u32 *unpacked)
{
	const u8 *d;
	u32 dlen;
	int ret = ea_data(info, len, &d, &dlen);

	if (ret)
		return ret;
	if (dlen != EA_INFO_LEN)
		return ea_bad("EA information of another size");
	*packed = refs_le16(d + EA_INFO_PACKED_OFF);
	*unpacked = refs_le32(d + EA_INFO_UNPACKED_OFF);
	return 0;
}

/**
 * refs_ea_parse() - check and index an EA information and EA list
 * @info: the whole 0xD0 value
 * @info_len: its length
 * @list: the whole 0xE0 value (joined)
 * @list_len: its length
 * @set: result; release with refs_ea_free(). On success it owns a copy of
 *	the list, so @info and @list may go away.
 *
 * Return: 0, -ENOMEM or -REFS_EFSCORRUPTED.
 */
int refs_ea_parse(const u8 *info, u32 info_len, const u8 *list,
		  u32 list_len, struct refs_ea_set *set)
{
	const u8 *d, *l;
	u32 dlen, llen, pos, n = 0, packed = 0;
	int ret;

	memset(set, 0, sizeof(*set));
	ret = ea_data(info, info_len, &d, &dlen);
	if (!ret)
		ret = ea_data(list, list_len, &l, &llen);
	if (ret)
		return ret;
	if (dlen != EA_INFO_LEN)
		return ea_bad("EA information of another size");
	set->packed = refs_le16(d + EA_INFO_PACKED_OFF);
	set->need = refs_le16(d + EA_INFO_NEED_OFF);
	if (set->packed > REFS_EA_PACKED_MAX)
		return ea_bad("packed size above 0xFFFB");
	if (refs_le32(d + EA_INFO_UNPACKED_OFF) != llen)
		return ea_bad("EA information and list disagree on the size");
	if (!llen || llen > EA_LIST_MAX)
		return ea_bad("EA list size");

	/* one pass to count and check (F-FEAT-056) */
	for (pos = 0; pos < llen; n++) {
		u32 elen, need;
		u8 nlen;
		u16 vlen;

		if (llen - pos < EA_ENT_HDR)
			return ea_bad("entry header beyond the list");
		elen = refs_le32(l + pos);
		nlen = l[pos + EA_ENT_NLEN_OFF];
		vlen = refs_le16(l + pos + EA_ENT_VLEN_OFF);
		need = EA_ENT_HDR + nlen + 1 + vlen;
		if (l[pos + EA_ENT_FLAGS_OFF] & ~REFS_EA_FLAG_NEED)
			return ea_bad("entry flags");
		if (!nlen)
			return ea_bad("entry without a name");
		if (elen < need || elen > llen - pos)
			return ea_bad("entry overruns the list");
		packed += 4 + nlen + 1 + vlen;	/* F-FEAT-055 */
		pos += elen;
	}
	if (packed != set->packed)
		return ea_bad("packed size does not match the entries");

	set->list = refs_alloc(llen);
	set->e = refs_zalloc(n * sizeof(*set->e));
	if (!set->list || !set->e) {
		refs_ea_free(set);
		return -ENOMEM;
	}
	memcpy(set->list, l, llen);
	set->list_len = llen;
	for (pos = 0; set->n < n; set->n++) {
		struct refs_ea *e = &set->e[set->n];
		const u8 *p = set->list + pos;

		e->flags = p[EA_ENT_FLAGS_OFF];
		e->name_len = p[EA_ENT_NLEN_OFF];
		e->val_len = refs_le16(p + EA_ENT_VLEN_OFF);
		e->name = p + EA_ENT_HDR;
		e->val = p + EA_ENT_HDR + e->name_len + 1;
		pos += refs_le32(p);
	}
	return 0;
}

struct ea_find {
	u8 *info;
	u32 info_len;
	u8 *list;
	u32 list_len;
	int seen;
};

static int ea_copy(const struct refs_attr *a, u8 **out, u32 *len)
{
	if (*out)
		return ea_bad("attribute twice");
	*out = refs_alloc(a->len ? a->len : 1);
	if (!*out)
		return -ENOMEM;
	memcpy(*out, a->val, a->len);
	*len = a->len;
	return 0;
}

static int ea_attr(void *ctx, const struct refs_attr *a)
{
	struct ea_find *f = ctx;

	if (a->type == REFS_ATTR_EA_INFO)
		return ea_copy(a, &f->info, &f->info_len);
	if (a->type == REFS_ATTR_EA_LIST)
		return ea_copy(a, &f->list, &f->list_len);
	return 0;
}

/**
 * refs_ea_read_rec() - the extended attributes of a record
 * @vol: the volume
 * @rv: the record (refs_ns_record())
 * @set: result; empty (n 0) for an entry without EAs; release with
 *	refs_ea_free()
 *
 * EAs exist from ReFS 3.8 on (F-FEAT-054: the driver refuses EA calls
 * below; owner 2026-11-24: read on every minor from 3.8 to 3.14). An entry
 * has both attributes or neither.
 *
 * Return: 0, -ENOMEM, -EOPNOTSUPP (EAs on a volume below 3.8) or
 * -REFS_EFSCORRUPTED.
 */
int refs_ea_read_rec(struct refs_volume *vol, const struct refs_recval *rv,
		     struct refs_ea_set *set)
{
	struct ea_find f = {};
	int ret;

	memset(set, 0, sizeof(*set));
	ret = refs_attr_iter(vol, rv, ea_attr, &f);
	if (!ret && (f.info || f.list)) {
		if (!f.info || !f.list) {
			ret = ea_bad("EA information without a list, or a list without one");
		} else if (vol->vbr.major != 3 || vol->vbr.minor < 8) {
			refs_err_ratelimited("extended attributes on a ReFS %u.%u volume: not supported",
					     vol->vbr.major, vol->vbr.minor);
			ret = -EOPNOTSUPP;
		} else {
			ret = refs_ea_parse(f.info, f.info_len, f.list,
					    f.list_len, set);
		}
	}
	refs_free(f.info);
	refs_free(f.list);
	return ret;
}

/**
 * refs_ea_read() - the extended attributes of a namespace entry
 * @ns: the namespace
 * @e: the entry (refs_ns_record() needs its stored name for files)
 * @set: result, as refs_ea_read_rec()
 *
 * Return: as refs_ns_record() and refs_ea_read_rec().
 */
int refs_ea_read(struct refs_ns *ns, const struct refs_entry *e,
		 struct refs_ea_set *set)
{
	struct refs_recval rv;
	int ret;

	memset(set, 0, sizeof(*set));
	ret = refs_ns_record(ns, e, &rv);
	if (ret)
		return ret;
	ret = refs_ea_read_rec(ns->vol, &rv, set);
	refs_recval_free(&rv);
	return ret;
}

/**
 * refs_ea_xattr_name() - the xattr name of an EA
 * @ea: the EA
 * @prefix: REFS_EA_XATTR_SYSTEM or REFS_EA_XATTR_USER
 * @out: the name, terminated
 * @max: room in @out
 *
 * Return: the name's length, -ENAMETOOLONG when it would be longer than an
 * xattr name may be, or -EINVAL when the EA's name holds a NUL byte (the
 * EA is then left out, with a log line).
 */
int refs_ea_xattr_name(const struct refs_ea *ea, const char *prefix,
		       char *out, size_t max)
{
	size_t p = strlen(prefix), n = p + ea->name_len;

	if (n > REFS_EA_XATTR_NAME_MAX || n + 1 > max) {
		refs_err_ratelimited("extended attribute %.*s: name too long for an xattr, left out",
				     ea->name_len, ea->name);
		return -ENAMETOOLONG;
	}
	/* a NUL would split the name in a listxattr() list */
	if (memchr(ea->name, 0, ea->name_len)) {
		refs_err_ratelimited("extended attribute with a NUL in its name, left out");
		return -EINVAL;
	}
	memcpy(out, prefix, p);
	memcpy(out + p, ea->name, ea->name_len);
	out[n] = 0;
	return n;
}

/**
 * refs_ea_free() - release a set from refs_ea_parse() or refs_ea_read_rec()
 * @set: the set (its fields are cleared)
 */
void refs_ea_free(struct refs_ea_set *set)
{
	refs_free(set->e);
	refs_free(set->list);
	memset(set, 0, sizeof(*set));
}

static u8 ea_upper(u8 c)
{
	return c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c;
}

/**
 * refs_ea_get() - find an EA by name, case-insensitively (F-FEAT-056)
 * @set: the set
 * @name: the name
 * @name_len: its length
 *
 * Return: the entry, or NULL.
 */
const struct refs_ea *refs_ea_get(const struct refs_ea_set *set,
				  const u8 *name, size_t name_len)
{
	u32 i;
	size_t k;

	for (i = 0; i < set->n; i++) {
		const struct refs_ea *e = &set->e[i];

		if (e->name_len != name_len)
			continue;
		for (k = 0; k < name_len; k++)
			if (ea_upper(e->name[k]) != ea_upper(name[k]))
				break;
		if (k == name_len)
			return e;
	}
	return NULL;
}

static bool wsl_u32(const struct refs_ea_set *set, const char *name, u32 *v)
{
	const struct refs_ea *e = refs_ea_get(set, (const u8 *)name,
					      strlen(name));

	if (!e || e->val_len != 4)
		return false;
	*v = refs_le32(e->val);
	return true;
}

/**
 * refs_ea_wsl() - WSL's Linux metadata among the EAs (F-FEAT-058)
 * @set: the set
 * @w: result; @w->have tells which values were present with their length
 *	(4 bytes, 8 for $LXDEV); others are left out
 */
void refs_ea_wsl(const struct refs_ea_set *set, struct refs_ea_wsl *w)
{
	const struct refs_ea *e;

	memset(w, 0, sizeof(*w));
	if (wsl_u32(set, "$LXUID", &w->uid))
		w->have |= REFS_WSL_UID;
	if (wsl_u32(set, "$LXGID", &w->gid))
		w->have |= REFS_WSL_GID;
	if (wsl_u32(set, "$LXMOD", &w->mode))
		w->have |= REFS_WSL_MODE;
	e = refs_ea_get(set, (const u8 *)"$LXDEV", 6);
	if (e && e->val_len == 8) {
		w->dev_major = refs_le32(e->val);
		w->dev_minor = refs_le32(e->val + 4);
		w->have |= REFS_WSL_DEV;
	}
}

/* The largest numbers Linux's 32-bit device number holds (12 and 20 bits) */
#define WSL_DEV_MAJOR_MAX	0xFFFU
#define WSL_DEV_MINOR_MAX	0xFFFFFU

/**
 * refs_ea_wsl_dev_ok() - $LXDEV present and a Linux device number
 * @w: the values of refs_ea_wsl()
 *
 * Spec 018 FR-005: a device node shows $LXDEV's major and minor (two u32,
 * F-FEAT-058) when both fit the 12-bit major and 20-bit minor of the
 * device number the kernel and FUSE carry (new_encode_dev()); else the
 * caller shows 0.
 *
 * Return: true when @w's numbers can be shown.
 */
bool refs_ea_wsl_dev_ok(const struct refs_ea_wsl *w)
{
	return (w->have & REFS_WSL_DEV) && w->dev_major <= WSL_DEV_MAJOR_MAX &&
	       w->dev_minor <= WSL_DEV_MINOR_MAX;
}
