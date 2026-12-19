// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_xattr.c - extended attributes of the kernel driver (spec 009 T007):
 * user.<stream> for named streams up to 64 KiB (FR-002), the Windows
 * attributes as ntfs3 offers them (FR-010, clarification 6: not listed)
 * and system.refs_reparse for reparse points other than links (FR-011);
 * the extended attributes as system.refs_ea.<NAME> (spec 015 T003). Only
 * the volume's own entries have them. A read-write mount (spec 038 T009)
 * writes user.<stream> and the attribute xattrs, as refs-fuse.
 */
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/xattr.h>

#include "refs_fs.h"
#include "refs_volinfo.h"
#include "refs_ea.h"
#include "refs_reparse.h"

/* Reparse data other than a link: shown raw */
static bool refs_has_raw_reparse(const struct refs_inode_info *ri)
{
	u32 tag = ri->e.rec.reparse_tag ? ri->e.rec.reparse_tag :
		  ri->e.ref_reparse_tag;

	return ri->kind == REFS_K_REAL && tag && !refs_entry_is_link(&ri->e);
}

static int refs_xattr_user_get(const struct xattr_handler *handler,
			       struct dentry *unused, struct inode *inode,
			       const char *name, void *buffer, size_t size)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_stream *s;
	u32 done = 0;
	u16 units;
	u64 len;
	u8 *name16;
	int ret;

	if (ri->kind != REFS_K_REAL || sbi->opts.mode == REFS_MAP_NONE)
		return -ENODATA;
	name16 = kmalloc(2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!name16)
		return -ENOMEM;
	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	refs_kns_prepare_read(inode);
#endif
	ret = refs_find_stream(sbi, &ri->e, name, strlen(name), name16, &units,
			       &len);
	if (ret == -ENOENT || (!ret && len > REFS_MAP_XATTR_MAX))
		ret = -ENODATA;		/* larger streams: only in the folder */
	if (!ret && buffer && size < len)
		ret = -ERANGE;
	if (!ret && buffer && len) {
		ret = refs_stream_open(sbi->ns, &ri->e, REFS_S_NAMED, name16,
				       units, &s);
		if (!ret) {
			ret = refs_stream_read(s, 0, buffer, len, &done);
			refs_stream_close(s);
		}
		if (!ret && done != len)
			ret = -EIO;
	}
	mutex_unlock(&sbi->lock);
	kfree(name16);
	if (ret) {
		refs_report_err(inode, ret);	/* spec 093 */
		return ret == -EUCLEAN ? -EIO : ret;
	}
	return len;
}

/* The value of the EA @ea_name (case-insensitive, F-FEAT-056) */
static int refs_xattr_ea_get(struct refs_sb_info *sbi,
			     struct refs_inode_info *ri, const char *ea_name,
			     void *buffer, size_t size)
{
	const struct refs_ea *ea;
	struct refs_ea_set set;
	int ret;

	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	/* the record where it is now (a link or a move may have moved it) */
	refs_kns_prepare_read(&ri->vfs_inode);
#endif
	ret = refs_ea_read(sbi->ns, &ri->e, &set);
	if (!ret) {
		ea = refs_ea_get(&set, (const u8 *)ea_name, strlen(ea_name));
		if (!ea)
			ret = -ENODATA;
		else if (buffer && size < ea->val_len)
			ret = -ERANGE;
		else if (buffer)
			memcpy(buffer, ea->val, ea->val_len);
		if (!ret)
			ret = ea->val_len;
		refs_ea_free(&set);
	}
	mutex_unlock(&sbi->lock);
	if (ret < 0)
		refs_report_err(&ri->vfs_inode, ret);	/* spec 093 */
	return ret == -EUCLEAN ? -EIO : ret;
}

/*
 * system.refs_compressed and system.refs_shared (spec 090 FR-007): bytes of
 * a file's data in compressed containers or in clusters other files name
 * too, in decimal; read by name, not listed (as the attribute xattrs)
 */
static int refs_xattr_marker(struct inode *inode, bool shared, void *buffer,
			     size_t size)
{
	struct refs_markers m;
	char val[24];
	int len, ret;

	if (!S_ISREG(inode->i_mode))
		return -ENODATA;
	ret = refs_file_markers(inode, &m, shared);
	if (ret)
		return ret;
	if (shared && !m.shared_known)
		return -ENODATA;
	len = scnprintf(val, sizeof(val), "%llu",
			(unsigned long long)(shared ? m.shared : m.compressed));
	if (buffer) {
		if (size < len)
			return -ERANGE;
		memcpy(buffer, val, len);
	}
	return len;
}

/*
 * system.ntfs_security (spec 096, as ntfs3 names it): the entry's Windows
 * security descriptor, self-relative (F-WR-044, F-REC-016); ReFS 3.4, 3.7
 * and 3.14 only; read by name, not listed. On a writable mount the record
 * is the volume's now (refs_kns_prepare_read(): a file the writer made or
 * changed commits first), so a new file shows the descriptor row the
 * writer gave it (refs_wsd.c, spec 034). Setting it is refused
 * (refs_xattr_system_set(): EOPNOTSUPP; EROFS on a read-only mount).
 */
static int refs_xattr_sd(struct inode *inode, void *buffer, size_t size)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	u8 *sd;
	u32 len;
	int ret;

	if (ri->kind != REFS_K_REAL)
		return -ENODATA;
	sd = kvmalloc(REFS_SD_MAX, GFP_KERNEL);
	if (!sd)
		return -ENOMEM;
	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	refs_kns_prepare_read(inode);
#endif
	ret = refs_security_get(sbi->vol, ri->e.rec.sec_hash,
				ri->e.rec.sec_index, sd, REFS_SD_MAX, &len);
	mutex_unlock(&sbi->lock);
	if (!ret && buffer) {
		if (size < len)
			ret = -ERANGE;
		else
			memcpy(buffer, sd, len);
	}
	kvfree(sd);
	if (ret == -EOPNOTSUPP)
		return -ENODATA;
	if (ret) {
		refs_report_err(inode, ret);	/* spec 093 */
		return ret == -EUCLEAN ? -EIO : ret;
	}
	return len;
}

/*
 * system.refs_integrity (2.4, F-WR-075): "1" when the entry has integrity
 * streams (attribute 0x8000), else "0"; readable by everyone, set by
 * refs_kns_integrity_set(); read by name, not listed
 */
static int refs_xattr_integrity(struct inode *inode, void *buffer,
				size_t size)
{
#ifdef REFS_FS_WRITE
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
#endif
	struct refs_inode_info *ri = REFS_I(inode);
	u32 attr;

#ifdef REFS_FS_WRITE
	if (sbi->kwr) {
		mutex_lock(&sbi->lock);
		refs_kns_prepare_read(inode);
		mutex_unlock(&sbi->lock);
	}
#endif
	attr = ri->e.rec.attributes;
	if (buffer) {
		if (size < 1)
			return -ERANGE;
		*(char *)buffer = attr & 0x8000 ? '1' : '0';
	}
	return 1;
}

static int refs_xattr_system_get(const struct xattr_handler *handler,
				 struct dentry *unused, struct inode *inode,
				 const char *name, void *buffer, size_t size)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_reparse rp;
	char full[64];
	u8 val[4];
	u32 len;
	int a, ret;

	if (ri->kind != REFS_K_REAL)
		return -ENODATA;
	/* "refs_ea.<NAME>" (the handler took "system."), spec 015 T003 */
	if (!strncmp(name, REFS_EA_XATTR_SYSTEM + XATTR_SYSTEM_PREFIX_LEN,
		     sizeof(REFS_EA_XATTR_SYSTEM) - 1 - XATTR_SYSTEM_PREFIX_LEN))
		return refs_xattr_ea_get(sbi, ri, name + sizeof(REFS_EA_XATTR_SYSTEM) -
					 1 - XATTR_SYSTEM_PREFIX_LEN, buffer, size);
	if (!strcmp(name, "refs_reparse")) {
		if (!refs_has_raw_reparse(ri))
			return -ENODATA;
		mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
		refs_kns_prepare_read(inode);
#endif
		ret = refs_reparse_read(sbi->ns, &ri->e, &rp);
		if (!ret) {
			len = rp.buf_len;
			if (buffer && size < len)
				ret = -ERANGE;
			else if (buffer)
				memcpy(buffer, rp.buf, len);
			refs_reparse_free(&rp);
		}
		mutex_unlock(&sbi->lock);
		if (ret) {
			refs_report_err(inode, ret);	/* spec 093 */
			return ret == -EUCLEAN ? -EIO : ret;
		}
		return len;
	}
	if (!strcmp(name, "refs_integrity"))
		return refs_xattr_integrity(inode, buffer, size);
	if (!strcmp(name, "ntfs_security"))
		return refs_xattr_sd(inode, buffer, size);
	if (!strcmp(name, "refs_compressed"))
		return refs_xattr_marker(inode, false, buffer, size);
	if (!strcmp(name, "refs_shared"))
		return refs_xattr_marker(inode, true, buffer, size);
	snprintf(full, sizeof(full), "%s%s", XATTR_SYSTEM_PREFIX, name);
	a = refs_map_attrib_of(full);
	if (a < 0)
		return -ENODATA;
#ifdef REFS_FS_WRITE
	if (sbi->kwr) {
		mutex_lock(&sbi->lock);
		refs_kns_prepare_read(inode);
		mutex_unlock(&sbi->lock);
	}
#endif
	len = refs_map_attrib(ri->e.rec.attributes, a, val);
	if (buffer) {
		if (size < len)
			return -ERANGE;
		memcpy(buffer, val, len);
	}
	return len;
}

#ifdef REFS_FS_WRITE
/* user.<stream>: the whole content, or the stream deleted (spec 038 T009) */
static int refs_xattr_user_set(const struct xattr_handler *handler,
			       REFS_IDMAP_CONST struct mnt_idmap *idmap,
			       struct dentry *unused,
			       struct inode *inode, const char *name,
			       const void *value, size_t size, int flags)
{
	return refs_kns_stream_set(inode, name, value, size, flags);
}

/*
 * the attribute xattrs, the EAs (system.refs_ea.<NAME>, spec 050 T012)
 * and system.refs_reparse (spec 051 T011); the others of system. are
 * read-only
 */
static int refs_xattr_system_set(const struct xattr_handler *handler,
				 REFS_IDMAP_CONST struct mnt_idmap *idmap,
				 struct dentry *unused,
				 struct inode *inode, const char *name,
				 const void *value, size_t size, int flags)
{
	const char *ea = REFS_EA_XATTR_SYSTEM + XATTR_SYSTEM_PREFIX_LEN;
	char full[64];
	int a;

	if (!strncmp(name, ea, strlen(ea)))
		return refs_kns_ea_set(idmap, inode, name + strlen(ea), value,
				       size, flags);
	if (!strcmp(name, "refs_reparse"))
		return refs_kns_reparse_set(inode, value, size, flags);
	if (!strcmp(name, "refs_integrity"))
		return refs_kns_integrity_set(inode, value, size);
	snprintf(full, sizeof(full), "%s%s", XATTR_SYSTEM_PREFIX, name);
	a = refs_map_attrib_of(full);
	if (a < 0)
		return -EOPNOTSUPP;
	return refs_kns_attrib_set(inode, a, value, size);
}
#endif

static const struct xattr_handler refs_xattr_user = {
	.prefix = XATTR_USER_PREFIX,
	.get = refs_xattr_user_get,
#ifdef REFS_FS_WRITE
	.set = refs_xattr_user_set,
#endif
};

static const struct xattr_handler refs_xattr_system = {
	.prefix = XATTR_SYSTEM_PREFIX,
	.get = refs_xattr_system_get,
#ifdef REFS_FS_WRITE
	.set = refs_xattr_system_set,
#endif
};

const struct xattr_handler * const refs_xattr_handlers[] = {
	&refs_xattr_user,
	&refs_xattr_system,
	NULL
};

/* The names listxattr returns, built in a growing buffer */
struct refs_xlist {
	char *buf;
	size_t len, max;
};

static int refs_xlist_add(struct refs_xlist *x, const char *name)
{
	size_t n = strlen(name) + 1;

	/*
	 * The VFS returns at most XATTR_LIST_MAX bytes of names (E2BIG
	 * beyond): a longer list is not built (review, below the bar: about
	 * 16k streams reached the kmalloc limit with a warning)
	 */
	if (x->len + n > XATTR_LIST_MAX)
		return -E2BIG;
	if (x->len + n > x->max) {
		size_t m = x->max ? 2 * x->max + n : 256 + n;
		char *p = krealloc(x->buf, m, GFP_KERNEL);

		if (!p)
			return -ENOMEM;
		x->buf = p;
		x->max = m;
	}
	memcpy(x->buf + x->len, name, n);
	x->len += n;
	return 0;
}

static int refs_xlist_stream(void *ctx, const struct refs_map_stream *ms)
{
	char xn[REFS_MAP_NAME_MAX + 1];

	if (ms->se->size > REFS_MAP_XATTR_MAX ||
	    refs_map_xattr_name(ms->name, ms->len, xn, sizeof(xn)) < 0)
		return 0;		/* only in the stream folder */
	return refs_xlist_add(ctx, xn);
}

/* system.refs_ea.<NAME> for every EA; damaged EAs leave the others listed */
static int refs_xlist_eas(struct refs_sb_info *sbi, struct refs_inode_info *ri,
			  struct refs_xlist *x)
{
	char xn[REFS_EA_XATTR_NAME_MAX + 1];
	struct refs_ea_set set;
	int ret = 0;
	u32 i;

	if (refs_ea_read(sbi->ns, &ri->e, &set))
		return 0;	/* logged; the EAs alone are refused */
	for (i = 0; !ret && i < set.n; i++)
		if (refs_ea_xattr_name(&set.e[i], REFS_EA_XATTR_SYSTEM, xn,
				       sizeof(xn)) > 0)
			ret = refs_xlist_add(x, xn);
	refs_ea_free(&set);
	return ret;
}

/**
 * refs_listxattr() - user.<stream> for streams up to 64 KiB,
 *	system.refs_reparse where present and system.refs_ea.<NAME> for the
 *	EAs; the attribute xattrs are not listed (as ntfs3)
 * @dentry: the entry
 * @buf: the names, or NULL for the size
 * @size: room in @buf
 *
 * Return: the length of the names, or a negative errno.
 */
ssize_t refs_listxattr(struct dentry *dentry, char *buf, size_t size)
{
	struct inode *inode = d_inode(dentry);
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_xlist x = {};
	ssize_t ret = 0;

	if (ri->kind != REFS_K_REAL)
		return 0;
	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	refs_kns_prepare_read(inode);
#endif
	if (sbi->opts.mode != REFS_MAP_NONE) {
		ret = refs_map_streams(sbi->ns, &ri->e, refs_xlist_stream, &x);
		if (ret == REFS_ITER_STOP)
			ret = 0;
	}
	if (!ret)
		ret = refs_xlist_eas(sbi, ri, &x);
	mutex_unlock(&sbi->lock);
	if (!ret && refs_has_raw_reparse(ri))
		ret = refs_xlist_add(&x, XATTR_SYSTEM_PREFIX "refs_reparse");
	if (!ret) {
		ret = x.len;
		if (buf && size < x.len)
			ret = -ERANGE;
		else if (buf)
			memcpy(buf, x.buf, x.len);
	}
	kfree(x.buf);
	if (ret < 0)
		refs_report_err(inode, ret);	/* spec 093 */
	return ret == -EUCLEAN ? -EIO : ret;
}
