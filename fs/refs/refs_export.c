// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_export.c - read-only NFS export of a kernel mount (spec 094).
 *
 * File handles hold the volume's own IDs, not inode numbers (those of
 * files moved on 3.4 come from a per-mount table), so they stay valid
 * across remounts while Windows does not change the volume:
 * - a directory: its object ID;
 * - a file: a directory that holds one of its names, and its identity as
 *   refs_entry_id() gives it (F-NS-020, F-REC-023). On a 3.4 volume that
 *   Server 2025 upgraded, (directory, file number) is not unique (F-NS-042),
 *   so the file is found by its identity among the directory's entries;
 * - an entry of the stream folder (spec 009): its inode number, valid
 *   while the inode is cached (ESTALE after that).
 * A directory's parent comes from the parent-child table (F-WR-025) on
 * 3.4, 3.7 and 3.14; elsewhere an uncached directory gives ESTALE.
 * Every core call holds the volume lock, as lookup does.
 */
#include <linux/exportfs.h>
#include <linux/fs.h>
#include <linux/slab.h>

#include "refs_fs.h"

enum {
	REFS_FH_DIR = 0x51,	/* u64 object ID */
	REFS_FH_FILE = 0x52,	/* u64 dir, u64 id.dir, u64 id.number, u32 moved */
	REFS_FH_VIRT = 0x53,	/* u64 inode number, u32 kind, u64 owner dir, u64 owner number */
};

#define REFS_FH_DIR_LEN		2
#define REFS_FH_FILE_LEN	7
#define REFS_FH_VIRT_LEN	7

static void fh_put64(__u32 *fh, u64 v)
{
	fh[0] = (u32)v;
	fh[1] = (u32)(v >> 32);
}

static u64 fh_get64(const __u32 *fh)
{
	return fh[0] | ((u64)fh[1] << 32);
}

static int refs_encode_fh(struct inode *inode, __u32 *fh, int *max_len,
			  struct inode *parent)
{
	struct refs_inode_info *ri = REFS_I(inode);
	int need, type;
	u64 loc;

	if (ri->kind != REFS_K_REAL) {
		need = REFS_FH_VIRT_LEN;
		type = REFS_FH_VIRT;
	} else if (ri->e.is_dir) {
		need = REFS_FH_DIR_LEN;
		type = REFS_FH_DIR;
	} else {
		need = REFS_FH_FILE_LEN;
		type = REFS_FH_FILE;
	}
	if (*max_len < need) {
		*max_len = need;
		return FILEID_INVALID;
	}
	*max_len = need;
	switch (type) {
	case REFS_FH_VIRT:
		fh_put64(fh, inode->i_ino);
		fh[2] = ri->kind;
		/* the owner, checked again: a hash collision or a forged handle
		 * must not open another entry (review of 1.6, finding 10)
		 */
		fh_put64(fh + 3, ri->id.dir);
		fh_put64(fh + 5, ri->id.number);
		break;
	case REFS_FH_DIR:
		fh_put64(fh, ri->e.dir_id);
		break;
	default:
		/*
		 * a directory that holds a name of the file: the parent the
		 * VFS names (a connectable handle), else where it was looked
		 * up (review of 1.6, finding 8)
		 */
		loc = 0;
		if (parent && REFS_I(parent)->kind == REFS_K_REAL)
			loc = REFS_I(parent)->e.dir_id;
		if (!loc)
			loc = READ_ONCE(ri->pdir);
		if (!loc)
			loc = ri->e.dir_id;
		fh_put64(fh, loc);
		fh_put64(fh + 2, ri->id.dir);
		fh_put64(fh + 4, ri->id.number);
		fh[6] = ri->id.moved;
		break;
	}
	return type;
}

/**
 * refs_dir_depth() - directories between a directory and the volume root,
 *	from the parent-child table (refs_ns_parent(); 3.4, 3.7, 3.14)
 * @sbi: the mount; its lock held
 * @dir: the directory's object ID
 * @depth: set to 0 for the root, 1 for a directory in it, and so on
 *
 * For a link reached through a file handle, whose dentry is disconnected
 * (review of 1.6, finding 2): its target is made relative by this depth.
 *
 * Return: 0, -ESTALE where the table cannot tell (other versions, a
 * missing row, a cycle), or a negative errno.
 */
int refs_dir_depth(struct refs_sb_info *sbi, u64 dir, u32 *depth)
{
	u64 parent;
	u32 n = 0;
	int ret;

	while (dir != REFS_NS_ROOT) {
		if (++n > REFS_NS_MAX_COMPONENTS)
			return -ESTALE;
		ret = refs_ns_parent(sbi->ns, dir, &parent);
		if (ret == -ENOENT || ret == -EOPNOTSUPP)
			return -ESTALE;
		if (ret)
			return ret;
		dir = parent;
	}
	*depth = n;
	return 0;
}

/* A directory's inode by object ID; volume lock held */
static struct inode *refs_export_dir(struct super_block *sb, u64 id)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_entry e = {};
	int ret;

	e.is_dir = true;
	e.dir_id = id;
	ret = refs_ns_stat_dir(sbi->ns, id, &e.rec);
	if (ret)
		return ERR_PTR(ret);
	return refs_iget(sb, &e, 0);
}

struct find_ctx {
	struct refs_file_id want;
	struct refs_entry e;
	u8 name16[2 * REFS_NS_NAME_MAX];
	bool found;
};

/* sub-type of a name that references a hard-linked file's record */
#define NAME_SUB_REF	2	/* F-NS-019 */

/*
 * The file entry with the wanted identity; its name copied out. A name of
 * a hard-linked file is a reference whose record the listing does not
 * resolve (no REFS_NS_INFO): its identity is its location, and its record
 * is read after the walk (review of 1.6, finding 1).
 */
static int find_file(void *ctx, const struct refs_entry *e)
{
	struct find_ctx *fc = ctx;
	struct refs_file_id id;

	if (e->is_dir || (e->rec_err && e->subtype != NAME_SUB_REF))
		return 0;
	refs_entry_id(e, &id);
	if (id.dir != fc->want.dir || id.number != fc->want.number ||
	    id.moved != fc->want.moved)
		return 0;
	fc->e = *e;
	if (e->name && e->name_len) {
		memcpy(fc->name16, e->name, 2 * e->name_len);
		fc->e.name = fc->name16;
	}
	fc->found = true;
	return REFS_ITER_STOP;
}

/* A file's inode from its handle; volume lock held */
static struct inode *refs_export_file(struct super_block *sb, const __u32 *fh)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct find_ctx *fc;
	struct inode *inode;
	u64 loc = fh_get64(fh);
	u32 depth = 0;
	int ret;

	fc = kzalloc(sizeof(*fc), GFP_KERNEL);
	if (!fc)
		return ERR_PTR(-ENOMEM);
	fc->want.dir = fh_get64(fh + 2);
	fc->want.number = fh_get64(fh + 4);
	fc->want.moved = fh[6];
	ret = refs_ns_list(sbi->ns, loc, 0, find_file, fc);
	if (!ret && !fc->found)
		ret = -ESTALE;
	if (!ret && fc->e.subtype == NAME_SUB_REF) {
		fc->e.rec_err = refs_ns_link_record(sbi->ns, fc->e.file_number,
						    fc->e.dir_id, &fc->e.rec);
		ret = fc->e.rec_err;
	}
	if (ret) {
		kfree(fc);
		return ERR_PTR(ret);
	}
	/* a link's size is its target's, which depends on its depth */
	if (refs_entry_is_link(&fc->e) && refs_dir_depth(sbi, loc, &depth))
		depth = 0;
	inode = refs_iget(sb, &fc->e, depth);
	if (!IS_ERR(inode) && !READ_ONCE(REFS_I(inode)->pdir))
		WRITE_ONCE(REFS_I(inode)->pdir, loc);
	kfree(fc);
	return inode;
}

/* The errors a handle lookup gives: anything that is not there is stale */
static struct dentry *refs_fh_result(struct inode *inode)
{
	int ret;

	if (!IS_ERR(inode))
		return d_obtain_alias(inode);
	ret = PTR_ERR(inode);
	if (ret == -ENOENT || ret == -ENOTDIR || ret == -EOPNOTSUPP)
		ret = -ESTALE;
	return ERR_PTR(ret == -EUCLEAN ? -EIO : ret);
}

static struct dentry *refs_fh_to_dentry(struct super_block *sb,
					struct fid *fid, int fh_len,
					int fh_type)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	const __u32 *fh = fid->raw;
	struct inode *inode;

	switch (fh_type) {
	case REFS_FH_DIR:
		if (fh_len < REFS_FH_DIR_LEN)
			return NULL;
		mutex_lock(&sbi->lock);
		inode = refs_export_dir(sb, fh_get64(fh));
		mutex_unlock(&sbi->lock);
		break;
	case REFS_FH_FILE:
		if (fh_len < REFS_FH_FILE_LEN)
			return NULL;
		mutex_lock(&sbi->lock);
		inode = refs_export_file(sb, fh);
		mutex_unlock(&sbi->lock);
		break;
	case REFS_FH_VIRT:
		if (fh_len < REFS_FH_VIRT_LEN)
			return NULL;
		inode = ilookup(sb, fh_get64(fh));
		if (!inode)
			return ERR_PTR(-ESTALE);
		if (REFS_I(inode)->kind != fh[2] ||
		    REFS_I(inode)->id.dir != fh_get64(fh + 3) ||
		    REFS_I(inode)->id.number != fh_get64(fh + 5)) {
			iput(inode);
			return ERR_PTR(-ESTALE);
		}
		break;
	default:
		return NULL;
	}
	return refs_fh_result(inode);
}

/* With subtree checking only: a file handle names a directory of it */
static struct dentry *refs_fh_to_parent(struct super_block *sb,
					struct fid *fid, int fh_len,
					int fh_type)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct inode *inode;

	if (fh_type != REFS_FH_FILE || fh_len < REFS_FH_FILE_LEN)
		return NULL;
	mutex_lock(&sbi->lock);
	inode = refs_export_dir(sb, fh_get64(fid->raw));
	mutex_unlock(&sbi->lock);
	return refs_fh_result(inode);
}

static struct dentry *refs_get_parent(struct dentry *child)
{
	struct super_block *sb = child->d_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(d_inode(child));
	struct inode *inode;
	u64 parent;
	int ret;

	if (ri->kind != REFS_K_REAL || !ri->e.is_dir)
		return ERR_PTR(-ESTALE);
	mutex_lock(&sbi->lock);
	ret = refs_ns_parent(sbi->ns, ri->e.dir_id, &parent);
	inode = ret ? ERR_PTR(ret) : refs_export_dir(sb, parent);
	mutex_unlock(&sbi->lock);
	return refs_fh_result(inode);
}

const struct export_operations refs_export_ops = {
	.encode_fh = refs_encode_fh,
	.fh_to_dentry = refs_fh_to_dentry,
	.fh_to_parent = refs_fh_to_parent,
	.get_parent = refs_get_parent,
};
