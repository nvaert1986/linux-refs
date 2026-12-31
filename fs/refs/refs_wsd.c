// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wsd.c - the security descriptor of a new file or directory when no
 * object to copy it from exists (spec 034 T014a, FR-017 step 2).
 *
 * Facts used:
 *  - F-WR-116 (Q-103 part 6 (6), V on 48 objects): layout (self-relative,
 *    revision 1, control 0x8C04, the DACL right after the 20-byte header,
 *    then the owner, then the group; DACL revision 2, no SACL); owner and
 *    group from the creating token; the DACL holds only inherited
 *    entries in the order of the parent's DACL, built per entry as the
 *    fact states for files and folders, with the generic mapping, the
 *    CREATOR OWNER / CREATOR GROUP substitution and the merge of
 *    duplicate effective entries.
 *  - F-WR-116 extended (Q-103 part 7 (2), Q-104 part 2 (1), V): any
 *    parent without control 0x0400 (control 0x8004: the root and any
 *    other folder) gives the child control 0x8004 and the same entries
 *    from the same rules, without the 0x10 flag; 3.4 and 3.7 never merge
 *    duplicates; 3.14 leaves out a file's entry that is byte-identical to
 *    an earlier one, folders keep the pair (REFS_WSD_DROP_DUP). A folder
 *    below such a folder gets that folder's own descriptor again (the
 *    rules reproduce it).
 *  - F-WR-044: the descriptor hash (start at 0; per u32 rotate left by 3
 *    and add the word), its "3.7 exception" (refs_wsd_hash_ver()) and the
 *    index rule (V since lab q104c, refs_wsd_index()).
 *  - F-BTREE-071: the order of object 0x530's rows (refs_wsd_key_cmp()).
 *
 * Refused (-EOPNOTSUPP): a parent without control 0x0400 whose control is
 * not exactly 0x8004 (not stated); H in F-WR-116: a parent with a SACL,
 * an entry
 * type other than access allowed (0) or denied (1) (object-type
 * entries), a parent without an inheritable entry for the new object,
 * CREATOR OWNER SERVER / CREATOR GROUP SERVER. The writer has no token:
 * the owner is Administrators (F-WR-116's value); the group is chosen by
 * refs_wsd_group().
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wsd.h"
#include "refs_wver.h"

#define SD_HDR		20
#define SD_CONTROL	0x8C04	/* F-WR-116 */
#define SD_CONTROL_LEG	0x8004	/* F-WR-116, a parent without 0x0400 */
#define SD_SELF_REL	0x8000
#define SD_DACL_PRES	0x0004
#define SD_SACL_PRES	0x0010
#define SD_DACL_AI	0x0400	/* DACL auto-inherited */
#define ACL_HDR		8
#define ACE_HDR		8	/* type, flags, size, mask */

#define ACE_OI		0x01
#define ACE_CI		0x02
#define ACE_NP		0x04
#define ACE_IO		0x08
#define ACE_INH		0x10

#define GEN_READ	0x80000000U
#define GEN_WRITE	0x40000000U
#define GEN_EXEC	0x20000000U
#define GEN_ALL		0x10000000U
#define GEN_MASK	(GEN_READ | GEN_WRITE | GEN_EXEC | GEN_ALL)

/* S-1-5-32-544, BUILTIN\Administrators */
const u8 refs_wsd_sid_admins[16] = {
	1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0 };

/**
 * refs_wsd_hash() - the hash of a descriptor (F-WR-044)
 * @sd: the self-relative descriptor
 * @len: its length (whole u32 words are hashed; a tail is ignored)
 *
 * Return: the hash.
 */
u32 refs_wsd_hash(const u8 *sd, u32 len)
{
	u32 h = 0, i;

	for (i = 0; i + 4 <= len; i += 4)
		h = ((h << 3) | (h >> 29)) + refs_le32(sd + i);
	return h;
}

/* Feed whole u32 words of @p to the hash (F-WR-044) */
static u32 hash_more(u32 h, const u8 *p, u32 len)
{
	u32 i;

	for (i = 0; i + 4 <= len; i += 4)
		h = ((h << 3) | (h >> 29)) + refs_le32(p + i);
	return h;
}

/* An offset field of the header, moved up by @cut when past the DACL */
static u32 off_word(const u8 *sd, u32 at, u32 end, u32 cut)
{
	u32 v = refs_le32(sd + at);

	return v >= end ? v - cut : v;
}

/**
 * refs_wsd_default_1x() - the descriptors Windows gives new objects on 1.x
 * @vkey: version key (refs_wver_key())
 * @dir: a folder's, else a file's
 *
 * The two of F-V1X-046 (b), the same on every volume the lab made. The file's
 * and the folder's are what an object inherits from a folder with the
 * latter. They hold the group of the server's own accounts, so a volume of
 * another server has other ones: use one only when the volume has its row.
 *
 * Return: the hash, whose row has index 1; 0 on 3.x.
 */
u32 refs_wsd_default_1x(unsigned int vkey, bool dir)
{
	switch (vkey) {
	case REFS_WVER_11:
		return dir ? 0xE30E0590 : 0x63858262;
	case REFS_WVER_12:
		return dir ? 0x75EF3987 : 0xF666B620;
	}
	return 0;
}

/**
 * refs_wsd_hash_ver() - the hash a version's Windows gives a descriptor
 *	(F-WR-044 with its "3.7 exception")
 * @sd: the self-relative descriptor (the stored bytes)
 * @len: its length
 * @vkey: version key (refs_wver_key())
 *
 * On 3.7 a DACL entry byte-identical to an earlier one is left out of the
 * hashed bytes (DACL size and count lowered, the owner, group and SACL
 * offsets past the DACL moved up by its size); the stored bytes keep it.
 * 3.4 and 3.14 hash the stored bytes, and so do 1.1 and 1.2 (F-V1X-054 (c)).
 * A descriptor whose DACL cannot be walked (or is not word-aligned) is
 * hashed as stored.
 *
 * Return: the hash.
 */
u32 refs_wsd_hash_ver(const u8 *sd, u32 len, unsigned int vkey)
{
	u32 dacl, dlen, p, q, cut = 0, h, end;
	u16 n, kept = 0, i;

	if (vkey != 7 || len < SD_HDR || !(refs_le16(sd + 2) & SD_DACL_PRES))
		return refs_wsd_hash(sd, len);
	dacl = refs_le32(sd + 16);
	if (dacl < SD_HDR || dacl % 4 || dacl > len - ACL_HDR)
		return refs_wsd_hash(sd, len);
	dlen = refs_le16(sd + dacl + 2);
	n = refs_le16(sd + dacl + 4);
	if (dlen < ACL_HDR || dlen % 4 || dlen > len - dacl)
		return refs_wsd_hash(sd, len);
	/* walk the entries: count the copies to leave out */
	for (i = 0, p = ACL_HDR; i < n; i++) {
		u16 la;
		bool dup = false;

		if (p + ACE_HDR > dlen)
			return refs_wsd_hash(sd, len);
		la = refs_le16(sd + dacl + p + 2);
		if (la < ACE_HDR || la % 4 || p + la > dlen)
			return refs_wsd_hash(sd, len);
		for (q = ACL_HDR; q < p && !dup; q += refs_le16(sd + dacl + q + 2))
			dup = refs_le16(sd + dacl + q + 2) == la &&
			      !memcmp(sd + dacl + q, sd + dacl + p, la);
		if (dup)
			cut += la;
		else
			kept++;
		p += la;
	}
	if (!cut)
		return refs_wsd_hash(sd, len);
	end = dacl + dlen;
	/* the header with the offsets moved, the bytes up to the DACL */
	h = hash_more(0, sd, 4);
	h = ((h << 3) | (h >> 29)) + off_word(sd, 4, end, cut);
	h = ((h << 3) | (h >> 29)) + off_word(sd, 8, end, cut);
	h = ((h << 3) | (h >> 29)) + off_word(sd, 12, end, cut);
	h = ((h << 3) | (h >> 29)) + refs_le32(sd + 16);
	h = hash_more(h, sd + SD_HDR, dacl - SD_HDR);
	/* the DACL header with the lowered size and count */
	h = ((h << 3) | (h >> 29)) + (sd[dacl] | sd[dacl + 1] << 8 |
				       (u32)(dlen - cut) << 16);
	h = ((h << 3) | (h >> 29)) + (kept | (u32)refs_le16(sd + dacl + 6) << 16);
	/* the entries without the later copies */
	for (i = 0, p = ACL_HDR; i < n; i++) {
		u16 la = refs_le16(sd + dacl + p + 2);
		bool dup = false;

		for (q = ACL_HDR; q < p && !dup; q += refs_le16(sd + dacl + q + 2))
			dup = refs_le16(sd + dacl + q + 2) == la &&
			      !memcmp(sd + dacl + q, sd + dacl + p, la);
		if (!dup)
			h = hash_more(h, sd + dacl + p, la);
		p += la;
	}
	/* the rest (owner, group) */
	return hash_more(h, sd + end, len - end);
}

/**
 * refs_wsd_sid_len() - the length of a SID
 * @sid: the SID
 * @room: bytes available
 * @len: set to 8 + 4 x the sub-authority count
 *
 * Return: 0, -REFS_EFSCORRUPTED for a SID that is not revision 1 or does
 * not fit.
 */
int refs_wsd_sid_len(const u8 *sid, u32 room, u32 *len)
{
	if (room < 8 || sid[0] != 1 || sid[1] > 15 ||
	    8u + 4u * sid[1] > room)
		return -REFS_EFSCORRUPTED;
	*len = 8u + 4u * sid[1];
	return 0;
}

/* S-1-3-<rid>: the creator SIDs */
static bool sid_creator(const u8 *sid, u32 len, u32 *rid)
{
	static const u8 auth3[6] = { 0, 0, 0, 0, 0, 3 };

	if (len != 12 || sid[1] != 1 || memcmp(sid + 2, auth3, 6))
		return false;
	*rid = refs_le32(sid + 8);
	return true;
}

static u32 map_generic(u32 m)
{
	u32 r = m & ~GEN_MASK;

	if (m & GEN_READ)
		r |= 0x120089;
	if (m & GEN_WRITE)
		r |= 0x120116;
	if (m & GEN_EXEC)
		r |= 0x1200A0;
	if (m & GEN_ALL)
		r |= 0x1F01FF;
	return r;
}

struct sd_out {
	u8 *acl;	/* the first entry */
	u32 room;
	u32 used;
	u16 count;
};

static int ace_put(struct sd_out *o, u8 type, u8 flags, u32 mask,
		   const u8 *sid, u32 slen)
{
	u8 *a;

	if (o->used + ACE_HDR + slen > o->room || o->count == 0xFFFF)
		return -ENOSPC;
	a = o->acl + o->used;
	a[0] = type;
	a[1] = flags;
	refs_put_le16(a + 2, ACE_HDR + slen);
	refs_put_le32(a + 4, mask);
	memcpy(a + ACE_HDR, sid, slen);
	o->used += ACE_HDR + slen;
	o->count++;
	return 0;
}

/*
 * The merge (F-WR-116): an effective entry granting exactly what an
 * earlier effective entry grants (same type, mask and SID) loses its
 * effective part: inherit-only when it is inheritable, else left out.
 * Return: true when @a (at @at) duplicates an earlier entry.
 */
static bool ace_dup(const struct sd_out *o, u32 at)
{
	const u8 *a = o->acl + at, *e;
	u16 la = refs_le16(a + 2);
	u32 p = 0;

	while (p < at) {
		e = o->acl + p;
		if (!(e[1] & ACE_IO) && e[0] == a[0] &&
		    refs_le16(e + 2) == la && !memcmp(e + 4, a + 4, la - 4))
			return true;
		p += refs_le16(e + 2);
	}
	return false;
}

/*
 * 3.14 below a parent without 0x0400 (F-WR-116): an entry byte-identical
 * to an earlier one is left out (files only; the caller decides).
 */
static void drop_exact(struct sd_out *o)
{
	u32 p = 0, q;

	while (p < o->used) {
		u8 *a = o->acl + p;
		u16 la = refs_le16(a + 2);
		bool dup = false;

		for (q = 0; q < p && !dup; q += refs_le16(o->acl + q + 2))
			dup = refs_le16(o->acl + q + 2) == la &&
			      !memcmp(o->acl + q, a, la);
		if (!dup) {
			p += la;
			continue;
		}
		memmove(a, a + la, o->used - p - la);
		o->used -= la;
		o->count--;
	}
}

static void merge(struct sd_out *o)
{
	u32 p = 0;

	while (p < o->used) {
		u8 *a = o->acl + p;
		u16 la = refs_le16(a + 2);

		if ((a[1] & ACE_IO) || !ace_dup(o, p)) {
			p += la;
			continue;
		}
		if (a[1] & (ACE_OI | ACE_CI)) {
			a[1] |= ACE_IO;
			p += la;
			continue;
		}
		memmove(a, a + la, o->used - p - la);
		o->used -= la;
		o->count--;
	}
}

/* One parent entry into the child's entries (F-WR-116) */
static int ace_inherit(struct sd_out *o, const u8 *ace, u32 slen, bool dir,
		       u8 inh, const u8 *owner, u32 olen, const u8 *group,
		       u32 glen)
{
	u8 type = ace[0], f = ace[1];
	u32 mask = refs_le32(ace + 4), rid;
	const u8 *sid = ace + ACE_HDR, *esid = sid;
	u32 elen = slen;
	bool creator = sid_creator(sid, slen, &rid);
	bool special = creator || (mask & GEN_MASK);
	u8 io = (f & (ACE_OI | ACE_CI)) | ACE_IO | inh;
	int ret;

	if (creator) {
		if (rid == 0) {
			esid = owner;
			elen = olen;
		} else if (rid == 1) {
			esid = group;
			elen = glen;
		} else {
			return -EOPNOTSUPP;	/* S-1-3-2, S-1-3-3: not stated */
		}
	}
	if (!dir) {
		if (!(f & ACE_OI))
			return 0;
		return ace_put(o, type, inh, map_generic(mask), esid, elen);
	}
	if (f & ACE_CI) {
		if (f & ACE_NP)
			return ace_put(o, type, inh, map_generic(mask), esid,
				       elen);
		if (!special)
			return ace_put(o, type, (f & (ACE_OI | ACE_CI)) | inh,
				       mask, sid, slen);
		ret = ace_put(o, type, inh, map_generic(mask), esid, elen);
		if (!ret)
			ret = ace_put(o, type, io, mask, sid, slen);
		return ret;
	}
	if ((f & ACE_OI) && !(f & ACE_NP))
		return ace_put(o, type, ACE_OI | ACE_IO | inh, mask, sid,
			       slen);
	return 0;
}

/* The DACL of a parent descriptor: its offset and size, checked */
static int parent_dacl(const u8 *p, u32 plen, u32 *at, u32 *len, u16 *n,
		       bool *legacy)
{
	u16 ctl;
	u32 dacl;

	if (plen < SD_HDR || p[0] != 1)
		return -REFS_EFSCORRUPTED;
	ctl = refs_le16(p + 2);
	if (!(ctl & SD_SELF_REL))
		return -REFS_EFSCORRUPTED;
	if ((ctl & SD_SACL_PRES) && refs_le32(p + 12))
		return -EOPNOTSUPP;	/* a parent with a SACL: H */
	*legacy = !(ctl & SD_DACL_AI);
	if (*legacy && ctl != SD_CONTROL_LEG)
		return -EOPNOTSUPP;	/* other controls: not stated */
	dacl = refs_le32(p + 16);
	if (!(ctl & SD_DACL_PRES) || !dacl)
		return -EOPNOTSUPP;	/* no DACL: not stated */
	if (dacl > plen - ACL_HDR || (p[dacl] != 2 && p[dacl] != 4) ||
	    refs_le16(p + dacl + 2) < ACL_HDR ||
	    refs_le16(p + dacl + 2) > plen - dacl)
		return -REFS_EFSCORRUPTED;
	*at = dacl;
	*len = refs_le16(p + dacl + 2);
	*n = refs_le16(p + dacl + 4);
	return 0;
}

/**
 * refs_wsd_inherit_ex() - the descriptor Windows gives a new object
 *	(F-WR-116)
 * @parent: the parent directory's self-relative descriptor
 * @plen: its length
 * @dir: the new object is a directory
 * @flags: REFS_WSD_DROP_DUP (3.14's rule for files below a parent
 *	without control 0x0400)
 * @owner: the owner SID (the creating token's owner)
 * @group: the group SID (the creating token's primary group)
 * @out: gets the descriptor
 * @max: room in @out
 * @olen: set to its length
 *
 * Return: 0, -EINVAL, -REFS_EFSCORRUPTED for a malformed parent or SID,
 * -EOPNOTSUPP for what F-WR-116 does not state (see the file comment),
 * -ENOSPC for a small @out.
 */
int refs_wsd_inherit_ex(const u8 *parent, u32 plen, bool dir,
			unsigned int flags, const u8 *owner, const u8 *group,
			u8 *out, u32 max, u32 *olen)
{
	struct sd_out o = {};
	u32 dacl, dlen, olen_s, glen, p, i;
	bool legacy = false;
	u16 n;
	int ret;

	if (!parent || !owner || !group || !out || !olen)
		return -EINVAL;
	ret = refs_wsd_sid_len(owner, 68, &olen_s);
	if (!ret)
		ret = refs_wsd_sid_len(group, 68, &glen);
	if (!ret)
		ret = parent_dacl(parent, plen, &dacl, &dlen, &n, &legacy);
	if (ret)
		return ret;
	if (max < SD_HDR + ACL_HDR + olen_s + glen)
		return -ENOSPC;
	o.acl = out + SD_HDR + ACL_HDR;
	o.room = max - SD_HDR - ACL_HDR - olen_s - glen;
	for (i = 0, p = ACL_HDR; i < n; i++) {
		const u8 *ace = parent + dacl + p;
		u32 alen, slen;

		if (p + ACE_HDR > dlen)
			return -REFS_EFSCORRUPTED;
		alen = refs_le16(ace + 2);
		if (alen < ACE_HDR + 8 || p + alen > dlen)
			return -REFS_EFSCORRUPTED;
		if (ace[0] > 1)
			return -EOPNOTSUPP;	/* object-type entries: H */
		ret = refs_wsd_sid_len(ace + ACE_HDR, alen - ACE_HDR, &slen);
		if (!ret)
			ret = ace_inherit(&o, ace, slen, dir,
					  legacy ? 0 : ACE_INH, owner, olen_s,
					  group, glen);
		if (ret)
			return ret;
		p += alen;
	}
	if (!legacy)
		merge(&o);
	else if (!dir && (flags & REFS_WSD_DROP_DUP))
		drop_exact(&o);
	if (!o.count)
		return -EOPNOTSUPP;	/* nothing inherited: H */
	memset(out, 0, SD_HDR + ACL_HDR);
	out[0] = 1;
	refs_put_le16(out + 2, legacy ? SD_CONTROL_LEG : SD_CONTROL);
	refs_put_le32(out + 4, SD_HDR + ACL_HDR + o.used);
	refs_put_le32(out + 8, SD_HDR + ACL_HDR + o.used + olen_s);
	refs_put_le32(out + 16, SD_HDR);
	out[SD_HDR] = 2;
	refs_put_le16(out + SD_HDR + 2, ACL_HDR + o.used);
	refs_put_le16(out + SD_HDR + 4, o.count);
	memcpy(out + SD_HDR + ACL_HDR + o.used, owner, olen_s);
	memcpy(out + SD_HDR + ACL_HDR + o.used + olen_s, group, glen);
	*olen = SD_HDR + ACL_HDR + o.used + olen_s + glen;
	return 0;
}

/**
 * refs_wsd_inherit() - refs_wsd_inherit_ex() with no flags
 * @parent: the parent directory's self-relative descriptor
 * @plen: its length
 * @dir: the new object is a directory
 * @owner: the owner SID
 * @group: the group SID
 * @out: gets the descriptor
 * @max: room in @out
 * @olen: set to its length
 *
 * Return: as refs_wsd_inherit_ex().
 */
int refs_wsd_inherit(const u8 *parent, u32 plen, bool dir, const u8 *owner,
		     const u8 *group, u8 *out, u32 max, u32 *olen)
{
	return refs_wsd_inherit_ex(parent, plen, dir, 0, owner, group, out,
				   max, olen);
}

/**
 * refs_wsd_group_none() - the group of a descriptor when it is a
 *	machine's None (S-1-5-21-x-y-z-513)
 * @sd: a self-relative descriptor
 * @len: its length
 *
 * Return: the SID inside @sd, or NULL.
 */
const u8 *refs_wsd_group_none(const u8 *sd, u32 len)
{
	static const u8 nt5[6] = { 0, 0, 0, 0, 0, 5 };
	u32 at, sl;

	if (len < SD_HDR)
		return NULL;
	at = refs_le32(sd + 8);
	if (!at || at >= len || refs_wsd_sid_len(sd + at, len - at, &sl))
		return NULL;
	if (sl == 28 && !memcmp(sd + at + 2, nt5, 6) &&
	    refs_le32(sd + at + 8) == 21 && refs_le32(sd + at + 24) == 513)
		return sd + at;
	return NULL;
}

/**
 * refs_wsd_group() - the group SID a new object gets (our choice)
 * @parent: the parent's self-relative descriptor
 * @plen: its length
 * @group: set to the SID to use (points into @parent or to a constant)
 *
 * F-WR-116: Windows takes the group from the creating token (the
 * machine's None, S-1-5-21-<machine>-513); the writer has no token. Our
 * choice: the parent's group when it has that form (the token that made
 * the parent), else Administrators (any valid SID makes a valid
 * descriptor, F-WR-116).
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_wsd_group(const u8 *parent, u32 plen, const u8 **group)
{
	const u8 *g;
	u32 at, len;

	*group = refs_wsd_sid_admins;
	if (plen < SD_HDR)
		return -REFS_EFSCORRUPTED;
	at = refs_le32(parent + 8);
	if (!at)
		return 0;
	if (at >= plen || refs_wsd_sid_len(parent + at, plen - at, &len))
		return -REFS_EFSCORRUPTED;
	g = refs_wsd_group_none(parent, plen);
	if (g)
		*group = g;
	return 0;
}

/**
 * refs_wsd_key_cmp() - the order of object 0x530's rows (F-BTREE-071)
 * @ctx: unused
 * @a: first key (16 bytes: u32 row length, u32 0, u32 index, u32 hash)
 * @alen: its length
 * @b: second key
 * @blen: its length
 * @res: set to <0, 0 or >0
 *
 * The first 8 bytes are not compared; index and hash are compared as one
 * unsigned 64-bit little-endian number: by hash, then by index.
 *
 * Return: 0, -REFS_EFSCORRUPTED for a key that is not 16 bytes.
 */
int refs_wsd_key_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res)
{
	u64 x, y;

	if (alen != REFS_WSD_KEY_LEN || blen != REFS_WSD_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	x = refs_le64(a + 8);
	y = refs_le64(b + 8);
	*res = x < y ? -1 : x > y;
	return 0;
}

/**
 * refs_wsd_index() - the index of a descriptor in object 0x530 (F-WR-044)
 * @same: number of rows with the descriptor's hash
 * @match: index of the row among them with the same length and bytes,
 *	0 for none
 *
 * Return: @match when nonzero (the row is reused), else 1 + @same.
 */
u32 refs_wsd_index(u32 same, u32 match)
{
	return match ? match : 1 + same;
}

/**
 * refs_wsd_row() - a row of object 0x530 (F-WR-044)
 * @sd: the descriptor
 * @len: its length
 * @hash: its hash (refs_wsd_hash_ver())
 * @index: its index
 * @key: gets the 16-byte key
 * @val: gets the value (12 + @len bytes)
 * @max: room in @val
 *
 * Return: the value length, or 0 when @val is too small.
 */
u32 refs_wsd_row(const u8 *sd, u32 len, u32 hash, u32 index, u8 *key,
		 u8 *val, u32 max)
{
	u32 rl = REFS_WSD_ROW_HDR + len, h = hash;

	if (rl > max)
		return 0;
	refs_put_le32(key, rl);
	refs_put_le32(key + 4, 0);
	refs_put_le32(key + 8, index);
	refs_put_le32(key + 12, h);
	refs_put_le32(val, h);
	refs_put_le32(val + 4, index);
	refs_put_le32(val + 8, rl);
	memcpy(val + REFS_WSD_ROW_HDR, sd, len);
	return rl;
}
