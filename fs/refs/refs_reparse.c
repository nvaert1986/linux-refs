// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_reparse.c - reparse points (spec 006 FR-031, T005).
 *
 * The 0xC0 attribute of a record (the file's, or a directory's own record
 * for directory symlinks and junctions) holds a value with the header of
 * F-REC-043 (body offset 0x0C, F-REC-079) whose body is the Windows
 * reparse buffer (F-REC-077): u32 tag, u16 data length, u16 reserved, then
 * the data. Symlinks (0xA000000C): u16 substitute name offset and length,
 * u16 print name offset and length, u32 flags (bit 0 = relative), the path
 * buffer; junctions (0xA0000003) the same without the flags (F-REC-087).
 * Offsets are relative to the path buffer, lengths in bytes. Non-Microsoft
 * tags (bit 31 clear) carry a 16-byte GUID before their data; any tag can
 * occur (F-REC-088). The standard information carries the same tag
 * (F-REC-087), which is checked.
 */
#include "refs_reparse.h"
#include "refs_wrp.h"
#include "refs_le.h"
#include "refs_util.h"

#define RP_HDR			8	/* tag, data length, reserved */
#define RP_TAG_OFF		0
#define RP_DLEN_OFF		4
#define RP_GUID_LEN		16
#define RP_NAMES_LEN		8	/* the four u16 name fields */
#define RP_FLAGS_LEN		4	/* symlinks only */
#define RP_FLAG_RELATIVE	0x1	/* F-REC-087: 1 relative, 0 absolute */

#define VAL_HDR			0x0C	/* F-REC-043, F-REC-079 */
#define VAL_BODY_LEN_OFF	0x04
#define VAL_BODY_OFF_OFF	0x08

static int rp_bad(const char *what)
{
	refs_err_ratelimited("reparse point: %s", what);
	return -REFS_EFSCORRUPTED;
}

/* One name inside the path buffer: even offset and length, inside it */
static int name_in(const u8 *pbuf, u32 plen, u16 off, u16 len,
		   const u8 **name, u16 *units)
{
	if ((off | len) & 1 || off > plen || len > plen - off)
		return rp_bad("name outside its buffer");
	*name = pbuf + off;
	*units = len / 2;
	return 0;
}

/**
 * refs_reparse_parse() - parse a Windows reparse buffer
 * @buf: the buffer (the body of the 0xC0 attribute)
 * @len: its length; bytes after the buffer are ignored
 * @r: result; its pointers point into @buf, @r->buf is not set
 *
 * Return: 0; -EUCLEAN for a tag of 0, a buffer shorter than its data
 * length, or names outside the path buffer; -EOPNOTSUPP for symlink flag
 * bits other than bit 0 (only 0 and 1 are known, F-REC-087).
 */
int refs_reparse_parse(const u8 *buf, u32 len, struct refs_reparse *r)
{
	u32 dlen, hdr = RP_HDR, flags, plen;
	const u8 *d, *pbuf;
	int ret;

	memset(r, 0, sizeof(*r));
	if (len < RP_HDR)
		return rp_bad("buffer too short");
	r->tag = refs_le32(buf + RP_TAG_OFF);
	dlen = refs_le16(buf + RP_DLEN_OFF);
	if (!r->tag)
		return rp_bad("tag 0");
	if (!(r->tag & REFS_TAG_MICROSOFT)) {
		hdr += RP_GUID_LEN;		/* F-REC-088 */
		if (len < hdr)
			return rp_bad("buffer too short for its GUID");
		r->guid = buf + RP_HDR;
	}
	if (dlen > len - hdr)
		return rp_bad("data longer than the buffer");
	d = buf + hdr;
	r->data = d;
	r->data_len = dlen;

	if (r->tag != REFS_TAG_SYMLINK && r->tag != REFS_TAG_JUNCTION)
		return 0;
	plen = RP_NAMES_LEN + (r->tag == REFS_TAG_SYMLINK ? RP_FLAGS_LEN : 0);
	if (dlen < plen)
		return rp_bad("link data too short");
	pbuf = d + plen;
	plen = dlen - plen;
	ret = name_in(pbuf, plen, refs_le16(d), refs_le16(d + 2), &r->subst,
		      &r->subst_len);
	if (!ret)
		ret = name_in(pbuf, plen, refs_le16(d + 4), refs_le16(d + 6),
			      &r->print, &r->print_len);
	if (ret)
		return ret;
	if (!r->subst_len)
		return rp_bad("empty link target");
	if (r->tag == REFS_TAG_SYMLINK) {
		flags = refs_le32(d + RP_NAMES_LEN);
		if (flags & ~RP_FLAG_RELATIVE) {
			refs_err_ratelimited("symlink flags 0x%x not supported",
					     flags);
			return -EOPNOTSUPP;
		}
		r->relative = flags & RP_FLAG_RELATIVE;
	}
	return 0;
}

struct find_ctx {
	u8 *body;
	u32 len;
	u32 count;
};

static int find_c0(void *ctx, const struct refs_attr *a)
{
	struct find_ctx *f = ctx;
	u32 body;

	if (a->type != REFS_ATTR_REPARSE)
		return 0;
	if (++f->count > 1)
		return rp_bad("two reparse attributes");
	if (a->len < VAL_HDR)
		return rp_bad("value too short");
	body = refs_le32(a->val + VAL_BODY_LEN_OFF);
	if (refs_le16(a->val + VAL_BODY_OFF_OFF) != VAL_HDR ||
	    body > a->len - VAL_HDR)
		return rp_bad("body outside the value");
	f->body = refs_zalloc(body ? body : 1);
	if (!f->body)
		return -ENOMEM;
	memcpy(f->body, a->val + VAL_HDR, body);
	f->len = body;
	return 0;
}

/**
 * refs_reparse_read_rec() - the reparse point of a record
 * @vol: the volume
 * @rv: the record (refs_ns_record()); not kept
 * @r: result; release with refs_reparse_free()
 *
 * Return: 0; -ENODATA when the record is no reparse point; -EUCLEAN when
 * the 0xC0 attribute and the tag in the standard information disagree
 * (F-REC-087), or as refs_reparse_parse() and refs_attr_iter().
 */
int refs_reparse_read_rec(struct refs_volume *vol,
			  const struct refs_recval *rv, struct refs_reparse *r)
{
	struct find_ctx f = {};
	int ret;

	memset(r, 0, sizeof(*r));
	ret = refs_attr_iter(vol, rv, find_c0, &f);
	if (!ret && !f.count)
		ret = rv->rec.reparse_tag ?
		      rp_bad("tag without a reparse attribute") : -ENODATA;
	if (!ret)
		ret = refs_reparse_parse(f.body, f.len, r);
	if (!ret && r->tag != rv->rec.reparse_tag)
		ret = rp_bad("tag differs from the standard information");
	if (ret) {
		refs_free(f.body);
		memset(r, 0, sizeof(*r));
		return ret;
	}
	r->buf = f.body;
	r->buf_len = f.len;
	return 0;
}

/**
 * refs_reparse_read() - the reparse point of an entry
 * @ns: the namespace
 * @e: the entry (a file, or a directory: its own record)
 * @r: result; release with refs_reparse_free()
 *
 * Return: as refs_ns_record() and refs_reparse_read_rec().
 */
int refs_reparse_read(struct refs_ns *ns, const struct refs_entry *e,
		      struct refs_reparse *r)
{
	struct refs_recval rv;
	int ret;

	memset(r, 0, sizeof(*r));
	ret = refs_ns_record(ns, e, &rv);
	if (ret)
		return ret;
	ret = refs_reparse_read_rec(ns->vol, &rv, r);
	refs_recval_free(&rv);
	return ret;
}

static bool put_unit(u8 *out, u32 max, u32 *n, u16 u)
{
	if (*n >= max)
		return false;
	out[2 * *n] = u & 0xff;
	out[2 * *n + 1] = u >> 8;
	(*n)++;
	return true;
}

static u16 ascii_upper(u16 u)
{
	return u >= 'a' && u <= 'z' ? u - 0x20 : u;
}

/**
 * refs_reparse_target() - the Linux symlink text of a symlink or junction
 * @r: a parsed link (refs_reparse_parse() or refs_reparse_read*())
 * @drive: the drive letter the volume had in Windows ('A' to 'Z'), or 0
 * @depth: how many directories the link sits below the volume root
 * @out: UTF-16LE result
 * @max_units: room in @out, in code units
 * @units: set to the result's length
 *
 * The substitute name (F-REC-087; what Windows resolves) as a Linux
 * target (spec 006 FR-023, spec 007 FR-013): a relative target with every
 * backslash turned into '/'; an absolute target "\??\X:\rest" on
 * @drive as "../" @depth times followed by rest with '/' ("." for the
 * drive root), so it points into the mounted volume; any other target
 * (another drive, UNC, a volume GUID, or no @drive) exactly as stored.
 *
 * Return: 0, -EINVAL when @r is no symlink or junction, -ENAMETOOLONG
 * when the result does not fit.
 */
int refs_reparse_target(const struct refs_reparse *r, u16 drive, u32 depth,
			u8 *out, u32 max_units, u32 *units)
{
	static const u16 nt[4] = { '\\', '?', '?', '\\' };
	const u8 *s = r->subst;
	u32 n = 0, i, len = r->subst_len, from = 0;
	bool rewrite = false, ok = true;

	*units = 0;
	if (!s || !len)
		return -EINVAL;
	if (r->relative) {
		for (i = 0; i < len && ok; i++) {
			u16 u = refs_le16(s + 2 * i);

			ok = put_unit(out, max_units, &n, u == '\\' ? '/' : u);
		}
		*units = n;
		return ok ? 0 : -ENAMETOOLONG;
	}
	if (drive && len >= 6) {
		rewrite = true;
		for (i = 0; i < 4; i++)
			rewrite &= refs_le16(s + 2 * i) == nt[i];
		rewrite &= ascii_upper(refs_le16(s + 8)) == ascii_upper(drive) &&
			   refs_le16(s + 10) == ':' &&
			   (len == 6 || refs_le16(s + 12) == '\\');
		from = len == 6 ? 6 : 7;
	}
	if (!rewrite) {
		if (len > max_units)
			return -ENAMETOOLONG;
		memcpy(out, s, 2 * len);
		*units = len;
		return 0;
	}
	for (i = 0; i < depth && ok; i++)
		ok = put_unit(out, max_units, &n, '.') &&
		     put_unit(out, max_units, &n, '.') &&
		     put_unit(out, max_units, &n, '/');
	if (from == len)
		ok = ok && put_unit(out, max_units, &n, '.');
	for (i = from; i < len && ok; i++) {
		u16 u = refs_le16(s + 2 * i);

		ok = put_unit(out, max_units, &n, u == '\\' ? '/' : u);
	}
	*units = n;
	return ok ? 0 : -ENAMETOOLONG;
}

/**
 * refs_reparse_free() - release what refs_reparse_read*() allocated
 * @r: the result, or one that was never filled
 */
void refs_reparse_free(struct refs_reparse *r)
{
	refs_free(r->buf);
	memset(r, 0, sizeof(*r));
}

/**
 * refs_entry_tag() - the reparse tag of an entry
 * @e: the entry
 *
 * Return: the tag of its record's standard information (+0x54), else of
 * its name reference (+0x44, F-REC-077), else 0.
 */
u32 refs_entry_tag(const struct refs_entry *e)
{
	return e->rec.reparse_tag ? e->rec.reparse_tag : e->ref_reparse_tag;
}

/**
 * refs_entry_ftype() - the Linux file type of an entry (spec 018)
 * @e: the entry
 *
 * From the tag alone, without reading the reparse buffer: symlinks and
 * junctions are links (F-REC-087); on a file, the AF_UNIX tag is a socket
 * (F-REC-088, F-REC-090: no data, a 24-byte buffer) and WSL's tags are
 * their Linux types (FR-001, F-FEAT-058: LX_SYMLINK a symlink with a
 * UTF-8 target, LX_FIFO, LX_CHR and LX_BLK without data). Every other
 * tag, and every tag on a directory, leaves the entry a plain file or
 * directory, as in 1.0.
 *
 * Return: the type.
 */
enum refs_ftype refs_entry_ftype(const struct refs_entry *e)
{
	return refs_tag_ftype(refs_entry_tag(e), e->is_dir);
}

/**
 * refs_tag_ftype() - the Linux file type a reparse tag gives (spec 018)
 * @tag: the tag, 0 for none
 * @dir: the entry is a directory
 *
 * Return: as refs_entry_ftype().
 */
enum refs_ftype refs_tag_ftype(u32 tag, bool dir)
{
	if (tag == REFS_TAG_SYMLINK || tag == REFS_TAG_JUNCTION)
		return REFS_FT_LINK;
	if (dir)
		return REFS_FT_DIR;
	switch (tag) {
	case REFS_TAG_AF_UNIX:
		return REFS_FT_SOCK;
	case REFS_TAG_LX_SYMLINK:
		return REFS_FT_LXLINK;
	case REFS_TAG_LX_FIFO:
		return REFS_FT_FIFO;
	case REFS_TAG_LX_CHR:
		return REFS_FT_CHR;
	case REFS_TAG_LX_BLK:
		return REFS_FT_BLK;
	default:
		return REFS_FT_REG;
	}
}

/**
 * refs_reparse_lx_target() - the target of WSL's LX_SYMLINK (FR-001)
 * @r: a parsed buffer of tag REFS_TAG_LX_SYMLINK
 * @target: set to the target inside @r's buffer (not NUL-terminated)
 * @len: set to its length in bytes
 *
 * F-FEAT-058: the data is a u32 version 2, then the target in UTF-8
 * without a terminator (data length 4 + target length). The target is
 * passed on as its bytes, as Linux keeps a symlink target.
 *
 * Return: 0; -EINVAL for another tag; -EUCLEAN for another version, an
 * empty target or one holding a NUL byte (no Linux target has one).
 */
int refs_reparse_lx_target(const struct refs_reparse *r, const u8 **target,
			   u32 *len)
{
	const u8 *t;
	u32 n;

	if (r->tag != REFS_TAG_LX_SYMLINK)
		return -EINVAL;
	if (r->data_len <= 4)
		return rp_bad("LX_SYMLINK without a target");
	if (refs_le32(r->data) != REFS_WRP_LX_VERSION)
		return rp_bad("LX_SYMLINK version not 2");
	t = r->data + 4;
	n = r->data_len - 4;
	if (memchr(t, 0, n))
		return rp_bad("LX_SYMLINK target with a NUL byte");
	*target = t;
	*len = n;
	return 0;
}
