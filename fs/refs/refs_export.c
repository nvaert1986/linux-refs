// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_export.c - NFS export and file handles of a read-only kernel
 * mount (1.6 spec 094, ported to 2.x).
 *
 * File handles hold the volume's own IDs, not inode numbers (those of
 * files moved on 3.4 come from a per-mount table), so they stay valid
 * across remounts while the volume does not change:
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
 *
 * 2.x (specs/094-nfs-export/IMPL-NOTES-2x.md):
 * - directory and file handles also carry the creation time of the
 *   record (F-REC-010) as a generation: a file or directory deleted and
 *   another made with the same IDs (by Windows or by the writer) never
 *   answers an old handle, which gives ESTALE instead. The 1.6 handle
 *   types (no creation time) are not accepted (ESTALE);
 * - every mount has export operations: fanotify allows a filesystem
 *   mark, which FAN_FS_ERROR needs (spec 093), only where handles can be
 *   encoded and decoded. NFS export of a writable mount is not
 *   supported all the same: while a writer runs every handle gives
 *   ESTALE (the writer's open transaction and commits are not what the
 *   reader's namespace shows), with a log line naming the reason, so an
 *   NFS client of such an export gets ESTALE. Encoding goes on (fanotify
 *   reports file IDs through it). After the writer stopped (a remount to
 *   read-only) handles resolve again, from the last commit;
 * - a file renamed into another directory or deleted gives ESTALE for
 *   its old handle; a directory keeps its handle across renames and
 *   moves (its object ID stays), and get_parent reads the parent-child
 *   table as the writer left it.
 */
#include <linux/exportfs.h>
#include <linux/fs.h>
#include <linux/slab.h>

#include "refs_fs.h"
#ifdef REFS_FS_WRITE
#include "refs_kwr.h"
#endif

enum {
	/* 0x51 and 0x52: 1.6's directory and file handles, not accepted */
	REFS_FH_VIRT = 0x53,	/* u64 inode number, u32 kind, u64 owner dir, u64 owner number */
	REFS_FH_DIR = 0x54,	/* u64 object ID, u64 creation time */
	/* u64 dir, u64 id.dir, u64 id.number, u32 moved, u64 creation time */
	REFS_FH_FILE = 0x55,
};

#define REFS_FH_DIR_LEN		4
#define REFS_FH_FILE_LEN	9
#define REFS_FH_VIRT_LEN	7

/*
 * A running writer (2.x): handles are not resolved (see above). Volume
 * lock held. A poisoned writer (FR-006) counts as running: what the
 * reader shows then is not settled either.
 */
static bool refs_export_writing(struct super_block *sb)
{
#ifdef REFS_FS_WRITE
	struct refs_kwr *k = REFS_SB(sb)->kwr;

	if (!sb_rdonly(sb) || (k && !k->stopped)) {
		pr_warn_ratelimited("refs: %pg: file handles are not resolved while the mount is writable (no NFS export of it)\n",
				    sb->s_bdev);
		return true;
	}
#endif
	return false;
}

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
		fh_put64(fh + 2, READ_ONCE(ri->e.rec.t.creation));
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
			loc = READ_ONCE(ri->wpdir);
		if (!loc)
			loc = ri->e.dir_id;
		fh_put64(fh, loc);
		fh_put64(fh + 2, ri->id.dir);
		fh_put64(fh + 4, ri->id.number);
		fh[6] = ri->id.moved;
		fh_put64(fh + 7, READ_ONCE(ri->e.rec.t.creation));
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

/*
 * A directory's inode by object ID; volume lock held. @created: the
 * creation time the handle holds, or U64_MAX for a parent (get_parent,
 * fh_to_parent), which is whatever directory holds the child now.
 */
static struct inode *refs_export_dir(struct super_block *sb, u64 id,
				     u64 created)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_entry e = {};
	int ret;

	e.is_dir = true;
	e.dir_id = id;
	ret = refs_ns_stat_dir(sbi->ns, id, &e.rec);
	if (ret)
		return ERR_PTR(ret);
	if (created != U64_MAX && e.rec.t.creation != created)
		return ERR_PTR(-ESTALE);	/* another directory now */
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
	/* another file with the same IDs now (2.x: the generation) */
	if (!ret && fc->e.rec.t.creation != fh_get64(fh + 7))
		ret = -ESTALE;
	if (ret) {
		kfree(fc);
		return ERR_PTR(ret);
	}
	/* a link's size is its target's, which depends on its depth */
	if (refs_entry_is_link(&fc->e) && refs_dir_depth(sbi, loc, &depth))
		depth = 0;
	inode = refs_iget(sb, &fc->e, depth);
	/* addressed by the name it was found by, as refs_lookup() does */
	if (!IS_ERR(inode) && !REFS_I(inode)->wpdir)
		WRITE_ONCE(REFS_I(inode)->wpdir, loc);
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
		inode = refs_export_writing(sb) ? ERR_PTR(-ESTALE) :
			refs_export_dir(sb, fh_get64(fh), fh_get64(fh + 2));
		mutex_unlock(&sbi->lock);
		break;
	case REFS_FH_FILE:
		if (fh_len < REFS_FH_FILE_LEN)
			return NULL;
		mutex_lock(&sbi->lock);
		inode = refs_export_writing(sb) ? ERR_PTR(-ESTALE) :
			refs_export_file(sb, fh);
		mutex_unlock(&sbi->lock);
		break;
	case REFS_FH_VIRT:
		if (fh_len < REFS_FH_VIRT_LEN)
			return NULL;
		mutex_lock(&sbi->lock);
		if (refs_export_writing(sb)) {
			mutex_unlock(&sbi->lock);
			return ERR_PTR(-ESTALE);
		}
		mutex_unlock(&sbi->lock);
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
	inode = refs_export_writing(sb) ? ERR_PTR(-ESTALE) :
		refs_export_dir(sb, fh_get64(fid->raw), U64_MAX);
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
	if (refs_export_writing(sb)) {
		mutex_unlock(&sbi->lock);
		return ERR_PTR(-ESTALE);
	}
	ret = refs_ns_parent(sbi->ns, ri->e.dir_id, &parent);
	inode = ret ? ERR_PTR(ret) : refs_export_dir(sb, parent, U64_MAX);
	mutex_unlock(&sbi->lock);
	return refs_fh_result(inode);
}

const struct export_operations refs_export_ops = {
	.encode_fh = refs_encode_fh,
	.fh_to_dentry = refs_fh_to_dentry,
	.fh_to_parent = refs_fh_to_parent,
	.get_parent = refs_get_parent,
};
