// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_kns.c - the namespace operations of a read-write mount (spec 038
 * T008, FR-016): create, mkdir, unlink, rmdir, rename, on the same core
 * calls refs-fuse makes (034, 037 FR-011 to FR-014). The VFS holds the
 * inode locks; the writer mutex (the core lock) is taken inside them
 * (FR-019).
 *
 * Coherence with the reader (it was written for a volume that does not
 * change): a commit reopens the volume (refs_wsess), so
 *  - every change stays in the open transaction until the commit work
 *    (commit= seconds), fsync, sync, unmount, a bound or the core's
 *    -EAGAIN commits it (037 FR-008, 038 FR-009; no commit per operation);
 *  - lookups while the transaction holds changes read the transaction's
 *    own view (refs_wns_lookup(), 037 FR-006): a name created, renamed or
 *    deleted a moment ago is found as it is there; a new entry's inode
 *    gets its entry the same way;
 *  - an inode changed in the open transaction is marked (refs_kns_mark():
 *    its record, data or, for a directory, its names); a stream read or a
 *    listing of a marked inode commits first (refs_kns_settle()), since the
 *    reader reads the last commit; other reads see the last commit, which
 *    equals the transaction's view for everything it did not change;
 *  - streams and listings opened before a commit are opened again after
 *    it (refs_sb_info.vgen).
 * Pending deletes (T010, FR-017, 034 FR-027): unlinking the last name of a
 * file that is open hides the name (lookups and listings skip it, the
 * core's pending list refuses it to new names) and keeps the row; the
 * delete runs when the inode is evicted, after the last close. A rename
 * over an open file is EBUSY, as refs-fuse's. An open file with other
 * names loses this name at once (refs-fuse hides it too; the kernel
 * keeps the inode alive through the other names).
 */
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/falloc.h>
#include <linux/math64.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/writeback.h>
#include <linux/xattr.h>

#include "refs_fs.h"
#include "refs_kwr.h"
#include "refs_name.h"
#include "refs_reparse.h"
#include "refs_upcase.h"
#include "refs_wea.h"
#include "refs_wrp.h"
#include "refs_wpolicy_feat.h"
#include "refs_wver.h"

/* 7.3.5 names the walk of an inode's aliases; 6.18 and 7.0 have d_u */
#ifndef for_each_alias
#define for_each_alias(dentry, inode) \
	hlist_for_each_entry(dentry, &(inode)->i_dentry, d_u.d_alias)
#endif

/* The stored form (UTF-16LE) of a dentry's name; Win32 rules are the core's */
static int refs_kns_name(const struct dentry *d, u8 *n16, u16 *units)
{
	size_t u = 0;
	int ret;

	if (d->d_name.len > NAME_BYTES)
		return -ENAMETOOLONG;
	ret = refs_display_to_utf16(d->d_name.name, d->d_name.len, n16,
				    REFS_NS_NAME_MAX, &u);
	if (ret)
		return ret == -ENAMETOOLONG ? ret : -EINVAL;
	if (!u)
		return -EINVAL;
	*units = (u16)u;
	return 0;
}

/* The open transaction holds changes the reader does not see */
static bool refs_kns_open_changes(struct refs_kwr *k)
{
	return k && !k->stopped && !k->w.poisoned && k->w.changed;
}

/**
 * refs_kns_mark() - @inode changed in the open transaction
 * @inode: the inode (a file's record or data, a directory's names)
 *
 * Context: holds the core lock.
 */
void refs_kns_mark(struct inode *inode)
{
	REFS_I(inode)->wtx = REFS_SB(inode->i_sb)->vgen + 1;
}

/**
 * refs_kns_changed() - may a read of @inode differ from the last commit
 * @inode: the inode
 *
 * True for an inode marked in the open transaction (refs_kns_mark()), a
 * directory while a name went without its inode at hand (refs_kwr.alldirs),
 * and an inode of the stream folder while anything is open (its owner's
 * streams change through the owner).
 *
 * Context: holds the core lock.
 * Return: true when its streams or listing must be read after a commit.
 */
bool refs_kns_changed(struct inode *inode)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_kwr *k = sbi->kwr;

	if (!refs_kns_open_changes(k))
		return false;
	if (ri->kind != REFS_K_REAL || ri->wtx == sbi->vgen + 1)
		return true;
	return S_ISDIR(inode->i_mode) && k->alldirs == sbi->vgen + 1;
}

/**
 * refs_kns_settle() - commit before a read that must see the open changes
 * @inode: the inode whose streams or listing are read
 *
 * The reader reads the last commit: when @inode changed in the open
 * transaction, that transaction commits first (refs-fuse's per-node rule,
 * 037 FR-006). Reads of an unchanged inode do not commit.
 *
 * Context: holds the core lock.
 */
void refs_kns_settle(struct inode *inode)
{
	if (refs_kns_changed(inode))
		refs_kwr_commit(inode->i_sb);
}

/**
 * refs_kns_lookup() - a name of a directory as the writer sees it
 * @dir: the directory
 * @n16: the name, UTF-16LE
 * @units: its length
 * @e: the entry (rec_err tells whether its record could be read)
 * @stored: room for the stored name (REFS_NS_NAME_MAX code units)
 * @changed: set when the entry may differ from the last commit (the inode
 *	made from it is marked, refs_kns_mark())
 *
 * While the open transaction holds changes, the transaction's view
 * (refs_wns_lookup()); a hard-link name commits first and is read by the
 * reader (its record is resolved there). Else the reader's lookup.
 *
 * Context: holds the core lock.
 * Return: 0, -ENOENT, or a negative errno.
 */
int refs_kns_lookup(struct inode *dir, const u8 *n16, u16 units,
		    struct refs_entry *e, u8 *stored, bool *changed)
{
	struct super_block *sb = dir->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_kwr *k = sbi->kwr;
	u64 dir_id = REFS_I(dir)->e.dir_id;
	struct refs_wns_ctx c;
	int ret;

	*changed = false;
	if (refs_kns_open_changes(k)) {
		refs_kwr_ctx(sb, &c);
		ret = refs_wns_lookup(k->w.tx, &c, dir_id, n16, units, e,
				      stored, changed);
		if (ret != -EAGAIN)
			return ret;
		*changed = false;
		ret = refs_kwr_commit(sb);
		if (!ret && k->w.poisoned)
			ret = -EIO;
		if (ret)
			return ret;
	}
	return refs_ns_lookup(sbi->ns, dir_id, n16, units, e, stored);
}

/*
 * -EAGAIN from the core (034): commit and run the operation once more.
 * Only when the transaction holds changes: after a commit the base is the
 * transaction's view, so a second -EAGAIN ends the loop (-EIO).
 */
static bool refs_kns_again(struct super_block *sb, int ret,
			   struct refs_wns_ctx *c)
{
	struct refs_kwr *k = REFS_SB(sb)->kwr;

	if (!refs_wsess_again(&k->w, ret) || refs_kwr_commit(sb) ||
	    k->w.poisoned)
		return false;
	refs_kwr_ctx(sb, c);
	return true;
}

/* After the core call: -EAGAIN left means the commit failed */
static int refs_kns_done(struct super_block *sb, int ret)
{
	if (ret == -EAGAIN)
		ret = -EIO;
	if (ret == -EOPNOTSUPP)
		pr_warn_ratelimited("refs: %pg: not supported yet: this change on this entry\n",
				    sb->s_bdev);
	return refs_kwr_done(sb, ret, 0);
}

/**
 * refs_kns_ro() - a file with the read-only attribute on a read-write mount
 * @inode: the inode
 *
 * Owner decision of 2026-12-07 (refs_wns_ro_file()): such a file is not
 * writable by anyone, root included, until chmod u+w clears the
 * attribute. Read-only mounts answer EROFS before this matters.
 *
 * Return: true when changes of @inode's data, size, times and named
 * streams are refused with EPERM (its delete and a rename over it:
 * refs_kns_ro_del(); its own rename is allowed, F-WR-120).
 */
bool refs_kns_ro(struct inode *inode)
{
	struct refs_inode_info *ri = REFS_I(inode);

	return REFS_SB(inode->i_sb)->kwr && ri->kind == REFS_K_REAL &&
	       S_ISREG(inode->i_mode) &&
	       refs_wns_ro_file(false, READ_ONCE(ri->e.rec.attributes));
}

/*
 * F-WR-120 (owner 2026-12-07, refined 2026-12-08 "like Windows"): a file
 * or folder with the read-only attribute is not deleted and not replaced
 * by a rename; it may be renamed and moved
 */
static bool refs_kns_ro_del(struct inode *inode)
{
	struct refs_inode_info *ri = REFS_I(inode);

	return REFS_SB(inode->i_sb)->kwr && ri->kind == REFS_K_REAL &&
	       refs_wns_ro_del(READ_ONCE(ri->e.rec.attributes));
}

/**
 * refs_kns_permission() - inode permission with the read-only attribute
 * @idmap: the mount's idmap
 * @inode: the inode
 * @mask: MAY_* bits
 *
 * A write access to a file with the read-only attribute is EPERM for
 * everyone, as for an immutable file (open for writing, O_TRUNC, user.*
 * xattrs); the rest is generic_permission().
 *
 * Return: 0 or a negative errno.
 */
int refs_kns_permission(REFS_IDMAP_CONST struct mnt_idmap *idmap,
			struct inode *inode,
			int mask)
{
	if ((mask & MAY_WRITE) && refs_kns_ro(inode))
		return -EPERM;
	return generic_permission(idmap, inode, mask);
}

/* A directory of the volume itself (not the stream folder) */
static int refs_kns_dir_ok(struct inode *dir)
{
	return REFS_I(dir)->kind == REFS_K_REAL ? 0 : -EPERM;
}

/* The new entry @n16 of @dir from the open transaction, its inode marked */
static struct inode *refs_kns_fresh(struct inode *dir, const u8 *n16,
				    u16 units, u8 *stored,
				    struct dentry *dentry)
{
	struct refs_entry e;
	struct inode *inode;
	bool changed;
	int ret;

	ret = refs_kns_lookup(dir, n16, units, &e, stored, &changed);
	if (!ret && e.rec_err)
		ret = e.rec_err;
	if (ret)
		return ERR_PTR(ret == -EUCLEAN ? -EIO : ret);
	inode = refs_iget(dir->i_sb, &e, refs_dentry_depth(dentry));
	if (!IS_ERR(inode)) {
		refs_kns_mark(inode);
		REFS_I(inode)->wnew = REFS_SB(dir->i_sb)->vgen + 1;
	}
	return inode;
}

static void refs_kns_touch(struct inode *dir)
{
	inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
}

/*
 * create, mkdir, symlink and mknod: the core call, the commit, the new
 * inode; @uh: the reason set of the open that creates the file (NULL: a
 * path operation); @rp: the reparse buffer of a symlink or special file
 * (spec 051, refs_wns_create_rp()), NULL for a plain file or folder;
 * @dev: a device node (refs_wns_create_dev()), NULL otherwise
 */
static int refs_kns_new_rp(struct inode *dir, struct dentry *dentry,
			   bool is_dir, struct refs_wusn_hctx *uh,
			   const u8 *rp, u32 rplen,
			   const struct refs_wns_dev *dev)
{
	struct super_block *sb = dir->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_wns_new nw = {};
	struct refs_wns_ctx c;
	struct inode *inode = NULL;
	u64 now = refs_kwr_now(), id = 0;
	u16 units = 0;
	u8 *n16;
	int ret;

	ret = refs_kns_dir_ok(dir);
	if (ret)
		return ret;
	n16 = kmalloc(4 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!n16)
		return -ENOMEM;
	ret = refs_kns_name(dentry, n16, &units);
	if (ret)
		goto out;
	mutex_lock(&sbi->lock);
	/* the space a new name needs, as refs-fuse (037 FR-015) */
	ret = refs_kns_space(sb, 0);
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		do {
			c.usn_h = uh;
			if (is_dir)
				ret = refs_wns_mkdir(sbi->kwr->w.tx, &c,
						     &sbi->kwr->w.ids,
						     REFS_I(dir)->e.dir_id, n16,
						     units, now, &id);
			else if (dev)
				ret = refs_wns_create_dev(sbi->kwr->w.tx, &c,
							  REFS_I(dir)->e.dir_id,
							  n16, units, now, dev,
							  &nw);
			else if (rp)
				ret = refs_wns_create_rp(sbi->kwr->w.tx, &c,
							 REFS_I(dir)->e.dir_id,
							 n16, units, now, rp,
							 rplen, &nw);
			else
				ret = refs_wns_create(sbi->kwr->w.tx, &c,
						      REFS_I(dir)->e.dir_id,
						      n16, units, now, &nw);
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		/*
		 * a device node: committed at once, so the new inode reads its
		 * $LXDEV (and with -o wsl its owner and mode) from the EAs
		 * just written (spec 018 FR-005)
		 */
		if (!ret && dev) {
			ret = refs_kwr_commit(sb);
			if (!ret && sbi->kwr->w.poisoned)
				ret = -EIO;
		}
	}
	if (!ret) {
		refs_kns_mark(dir);
		inode = refs_kns_fresh(dir, n16, units,
				       n16 + 2 * REFS_NS_NAME_MAX, dentry);
		if (IS_ERR(inode))
			ret = PTR_ERR(inode);
		else
			REFS_I(inode)->wpdir = REFS_I(dir)->e.dir_id;
	}
	mutex_unlock(&sbi->lock);
	if (!ret) {
		refs_kns_touch(dir);
		d_instantiate(dentry, inode);
	}
out:
	kfree(n16);
	return ret;
}

static int refs_kns_new(struct inode *dir, struct dentry *dentry, bool is_dir,
			struct refs_wusn_hctx *uh)
{
	return refs_kns_new_rp(dir, dentry, is_dir, uh, NULL, 0, NULL);
}

/* mknod of a regular file (and creat without atomic_open): by path */
int refs_kns_create(REFS_IDMAP_CONST struct mnt_idmap *idmap, struct inode *dir,
		    struct dentry *dentry, umode_t mode, bool excl)
{
	return refs_kns_new(dir, dentry, false, NULL);
}

struct dentry *refs_kns_mkdir(REFS_IDMAP_CONST struct mnt_idmap *idmap,
			      struct inode *dir,
			      struct dentry *dentry, umode_t mode)
{
	return ERR_PTR(refs_kns_new(dir, dentry, true, NULL));
}

/*
 * symlink(2) (spec 051 FR-011, FR-012; F-WR-134): a new file with the
 * reparse point of owner decision O-1 in the same operation. A relative
 * target that fits Windows' name rules is a Windows symbolic link in the
 * form `mklink` writes (refs_wrp_build_win_link()), every other target
 * LX_SYMLINK (refs_wrp_build_lx_link()). Always a file link: Linux cannot
 * say whether the target is a folder. 3.4, 3.7 and 3.14 only. On 3.4
 * and 3.7 the record of either form is two-level as Windows writes it
 * (F-WR-134 R-10, R-11); a record that would need more answers
 * ENAMETOOLONG. The readers show LX_SYMLINK as a symlink with its target
 * (spec 018 FR-001).
 */
int refs_kns_symlink(REFS_IDMAP_CONST struct mnt_idmap *idmap,
		     struct inode *dir,
		     struct dentry *dentry, const char *target)
{
	size_t len = strlen(target);
	u32 blen = 0, tag;
	u8 *buf;
	int ret;

	if (!len)
		return -ENOENT;
	if (len > REFS_WRP_LX_TARGET_MAX)
		return -ENAMETOOLONG;
	tag = refs_wrp_link_form((const u8 *)target, len);
	if (!tag)
		return -EINVAL;
	buf = kmalloc(REFS_WRP_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (tag == REFS_TAG_SYMLINK)
		ret = refs_wrp_build_win_link((const u8 *)target, len, buf,
					      REFS_WRP_MAX, &blen);
	else
		ret = refs_wrp_build_lx_link((const u8 *)target, len, buf,
					     REFS_WRP_MAX, &blen);
	if (!ret)
		ret = refs_kns_new_rp(dir, dentry, false, NULL, buf, blen,
				      NULL);
	if (ret == -E2BIG)
		ret = -ENAMETOOLONG;
	kfree(buf);
	return ret;
}

/*
 * mknod(2) other than a regular file (spec 051 FR-013; F-WR-134 R-1,
 * R-3): a FIFO is LX_FIFO, a socket AF_UNIX in Windows' 24-byte form,
 * both without data, on 3.4, 3.7 and 3.14. Device nodes are LX_CHR and
 * LX_BLK with the four LX EAs in the same step (refs_wns_create_dev(),
 * F-WR-134 R-8): $LXUID and $LXGID the caller's (through the mount's
 * idmap), $LXMOD the mode, $LXDEV the numbers; 3.14 only, the core
 * answers EOPNOTSUPP on 3.4 and 3.7 (no EAs). On 3.4 and 3.7 a FIFO's
 * and a socket's record is two-level (F-WR-134 R-11); one that does not
 * fit answers ENOSPC. The readers show all four as their Linux types
 * (spec 018 FR-001). A regular file of mknod(2) goes to ->create.
 */
int refs_kns_mknod(REFS_IDMAP_CONST struct mnt_idmap *idmap, struct inode *dir,
		   struct dentry *dentry, umode_t mode, dev_t rdev)
{
	u8 buf[REFS_WRP_AF_UNIX_LEN];
	struct refs_wns_dev dev = {};
	u32 blen = 0, tag;
	kuid_t uid;
	kgid_t gid;
	int ret;

	switch (mode & S_IFMT) {
	case S_IFIFO:
		tag = REFS_TAG_LX_FIFO;
		break;
	case S_IFSOCK:
		tag = REFS_TAG_AF_UNIX;
		break;
	case S_IFCHR:
		tag = REFS_TAG_LX_CHR;
		break;
	case S_IFBLK:
		tag = REFS_TAG_LX_BLK;
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (tag == REFS_TAG_LX_CHR || tag == REFS_TAG_LX_BLK) {
		uid = mapped_fsuid(idmap, i_user_ns(dir));
		gid = mapped_fsgid(idmap, i_user_ns(dir));
		if (!uid_valid(uid) || !gid_valid(gid))
			return -EOVERFLOW;
		dev.tag = tag;
		dev.uid = from_kuid(&init_user_ns, uid);
		dev.gid = from_kgid(&init_user_ns, gid);
		dev.mode = mode & (S_IFMT | 07777);
		dev.major = MAJOR(rdev);
		dev.minor = MINOR(rdev);
		ret = refs_kns_new_rp(dir, dentry, false, NULL, NULL, 0, &dev);
		return ret == -E2BIG ? -ENOSPC : ret;
	}
	ret = refs_wrp_build_special(tag, buf, sizeof(buf), &blen);
	if (!ret)
		ret = refs_kns_new_rp(dir, dentry, false, NULL, buf, blen,
				      NULL);
	return ret == -E2BIG ? -ENOSPC : ret;
}

/*
 * The name the writer addressed @inode by is gone and it has others:
 * address it by another name the dcache knows (looked up as the open
 * transaction has it, without the removed name). Core lock held.
 *
 * An alias a program holds outlives its name (d_delete() only unhashes it),
 * and the name can be another file's by now: only the entry of this very file
 * will do (dead-names.h). Without one, @inode stays without an address.
 */
static void refs_kns_readdress(struct inode *inode, struct dentry *gone)
{
	const struct refs_file_id *want = &REFS_I(inode)->id;
	struct dentry *a, *alias = NULL, *parent;
	struct refs_file_id id;
	struct refs_entry e;
	bool changed;
	u16 units = 0;
	u8 *buf;

	spin_lock(&inode->i_lock);
	for_each_alias(a, inode)
		if (a != gone && !d_unhashed(a)) {
			alias = dget(a);
			break;
		}
	spin_unlock(&inode->i_lock);
	if (!alias)
		return;
	parent = dget_parent(alias);
	buf = kmalloc(4 * REFS_NS_NAME_MAX, GFP_NOFS);
	if (buf && d_inode(parent) && !refs_kns_name(alias, buf, &units) &&
	    !refs_kns_lookup(d_inode(parent), buf, units, &e,
			     buf + 2 * REFS_NS_NAME_MAX, &changed) &&
	    !e.rec_err) {
		refs_entry_id(&e, &id);
		if (id.dir == want->dir && id.number == want->number &&
		    id.moved == want->moved) {
			refs_kns_set_entry(inode, &e);
			REFS_I(inode)->wpdir =
				REFS_I(d_inode(parent))->e.dir_id;
		}
	}
	kfree(buf);
	dput(parent);
	dput(alias);
}

/*
 * Another name addresses @inode, whose name (@gdir, @n16) went: a cached alias
 * other than @gone, else one its 0x40 record lists (refs_wns_other_name(); a
 * record changed in this transaction: commit, then again). An alias alone
 * misses a name not cached (dropped, or never looked up); refs-fuse, which knew
 * two names per file, lost the third this way (fuse-fuzz seed 4373).
 *
 * Context: holds the core lock; @inode has no address (wpdir 0).
 * Return: true when it has one again.
 */
static bool refs_kns_find_addr(struct inode *inode, struct dentry *gone,
			       u64 gdir, const u8 *n16, u16 nu)
{
	struct super_block *sb = inode->i_sb;
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 odir = 0;
	u16 ou = 0;
	u8 *buf;
	int ret;

	refs_kns_readdress(inode, gone);
	if (ri->wpdir)
		return true;
	buf = kmalloc(2 * REFS_NS_NAME_MAX, GFP_NOFS);
	if (!buf)
		return false;
	/*
	 * A context of the volume as it is now: the caller's change (its
	 * refs_kns_done()) and the lookups of refs_kns_readdress() can commit,
	 * and a commit closes the namespace and the volume a context of before
	 * points into (refs_wsess.c reopen())
	 */
	refs_kwr_ctx(sb, &c);
	do {
		ret = refs_wns_other_name(REFS_SB(sb)->kwr->w.tx, &c,
					  ri->e.file_number, ri->e.dir_id,
					  gdir, n16, nu, &odir, buf, &ou);
	} while (refs_kns_again(sb, ret, &c));
	if (!ret) {
		memcpy(ri->name16, buf, 2 * ou);
		ri->e.name = ri->name16;
		ri->e.name_len = ou;
		ri->wpdir = odir;
	}
	kfree(buf);
	return !ret;
}

/*
 * @inode is no longer on the volume, but a program may hold it: an open or
 * current folder, an O_PATH descriptor. Kept at its name, a chmod, utimes or
 * setxattr through it changes, and a refresh shows, whatever gets that name
 * next (dead-names.h). @gone: false when it has other names, but none was
 * found: its data are then an error to write, not to be dropped.
 *
 * Context: holds the core lock.
 */
static void refs_kns_no_addr(struct inode *inode, bool gone)
{
	REFS_I(inode)->wpdir = 0;
	REFS_I(inode)->e.name_len = 0;
	REFS_I(inode)->wgone = gone;
}

/**
 * refs_kns_hidden() - is a name of @dir_id unlinked while its file is open
 * @sbi: the mount
 * @dir_id: the directory
 * @name: the stored name (UTF-16LE)
 * @units: its length
 *
 * Context: holds the core lock.
 * Return: true when lookups and listings must not show it.
 */
bool refs_kns_hidden(struct refs_sb_info *sbi, u64 dir_id, const u8 *name,
		     u16 units)
{
	struct refs_wpend *p = refs_kwr_pend(sbi);

	return p->count && refs_wpend_lookup(p, sbi->ns->upcase, false,
					     dir_id, name, units);
}

/*
 * unlink of the last name of an open file: hide it (FR-017). The delete at
 * the last close runs every check now first (check_only): what it would
 * refuse (a 3.7 journal record the facts do not state, Q-104; a record or
 * table the delete does not handle) is refused at the unlink, before any
 * change, so a refused delete does not bring the name back later.
 */
static int refs_kns_hide(struct inode *dir, struct inode *inode,
			 const u8 *n16, u16 units, u64 now)
{
	struct super_block *sb = dir->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 fdir, fnum;
	int ret = 0;

	for (;;) {
		refs_kwr_ctx(sb, &c);
		c.usn_open_delete = true;
		c.check_only = true;
		ret = refs_wns_unlink(sbi->kwr->w.tx, &c,
				      REFS_I(dir)->e.dir_id, n16, units, now);
		if (!refs_kns_again(sb, ret, &c))
			break;
	}
	if (ret)
		return refs_kns_done(sb, ret);
	refs_kwr_ctx(sb, &c);
	if (sbi->kwr->w.usn)
		ret = refs_wns_usn_hide(sbi->kwr->w.tx, &c,
					REFS_I(dir)->e.dir_id, n16, units,
					now);
	refs_entry_key(&ri->e, &fdir, &fnum);
	if (!ret)
		ret = refs_wpend_add(&sbi->kwr->w.pend, REFS_I(dir)->e.dir_id,
				     n16, units, fdir, fnum);
	if (!ret) {
		ri->pending = true;
		refs_kns_mark(dir);
		/* a cached listing still has the name */
		refs_dirlist_free(REFS_I(dir)->mirror);
		REFS_I(dir)->mirror = NULL;
	}
	return refs_kns_done(sb, ret);
}

/*
 * 3.7 with the journal (F-USN-010): unlink of a name an open file was
 * opened through: hidden like the last name above, it goes from the
 * volume when the last file opened through it is released
 * (refs_kns_release()); the core checks that delete now.
 */
static int refs_kns_hhide(struct inode *dir, struct inode *inode,
			  const u8 *n16, u16 units, u64 now)
{
	struct super_block *sb = dir->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	int ret;

	for (;;) {
		refs_kwr_ctx(sb, &c);
		ret = refs_wns_hhide(sbi->kwr->w.tx, &c, ri->e.dir_id,
				     ri->e.file_number, REFS_I(dir)->e.dir_id,
				     n16, units, now);
		if (!refs_kns_again(sb, ret, &c))
			break;
	}
	if (!ret) {
		refs_kns_mark(dir);
		/* a cached listing still has the name */
		refs_dirlist_free(REFS_I(dir)->mirror);
		REFS_I(dir)->mirror = NULL;
	}
	return refs_kns_done(sb, ret);
}

/* The parent directory and name the core addresses @inode by */
static void refs_kns_addr(struct inode *inode, u64 *dir)
{
	struct refs_inode_info *ri = REFS_I(inode);

	*dir = ri->wpdir ? ri->wpdir : ri->e.dir_id;
}

/**
 * struct refs_kfile - an open file of a read-write mount with the change
 *	journal (file->private_data)
 * @wh: its open period (F-USN-010, 3.7 only; @wh.f NULL otherwise)
 * @uh: the reasons gathered through it (F-WR-060 part 2): writes at
 *	write(2) and mapped writes at the first write fault (refs_kns_unote()),
 *	size changes through it (ftruncate, O_TRUNC, fallocate), the file's
 *	creation by the open (refs_kns_create_open()); the Close record at
 *	the release
 */
struct refs_kfile {
	struct refs_whandle wh;
	struct refs_wusn_hctx uh;
};

/*
 * The reason set of an open file, NULL without the journal (a directory's
 * private_data is its listing)
 */
static struct refs_wusn_hctx *refs_kns_uh(struct file *file)
{
	struct refs_kfile *kf;

	if (!file || !S_ISREG(file_inode(file)->i_mode) ||
	    REFS_I(file_inode(file))->kind != REFS_K_REAL)
		return NULL;
	kf = file->private_data;
	return kf ? &kf->uh : NULL;
}

/**
 * refs_kns_open() - a file opened on a read-write mount: its handle state
 *	with the change journal (per-handle reasons; the open period of
 *	F-USN-010 on 3.7); nothing otherwise
 * @inode: the file
 * @file: the open file; @file->private_data gets a struct refs_kfile
 *
 * The name the file was opened through is its dentry's: a rename while it
 * is open moves the dentry and the core's entry with it.
 *
 * Return: 0, -ENOMEM, -ENOSPC (too many open files).
 */
int refs_kns_open(struct inode *inode, struct file *file)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_kfile *kf;
	struct dentry *parent;
	struct refs_wns_ctx c;
	bool journal = false;
	u16 units = 0;
	u8 *n16;
	int ret;

	if (!sbi->kwr || ri->kind != REFS_K_REAL)
		return 0;
	kf = kzalloc(sizeof(*kf), GFP_KERNEL);
	n16 = kmalloc(2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	parent = dget_parent(file->f_path.dentry);
	ret = kf && n16 ? 0 : -ENOMEM;
	if (!ret)
		ret = refs_kns_name(file->f_path.dentry, n16, &units);
	if (!ret) {
		mutex_lock(&sbi->lock);
		refs_kwr_ctx(inode->i_sb, &c);
		journal = !!c.usn;
		/* through /proc/self/fd of an O_PATH descriptor */
		ret = ri->wgone ? -ENOENT :
		      refs_wns_hopen(&c, ri->e.dir_id, ri->e.file_number,
				     REFS_I(d_inode(parent))->e.dir_id, n16,
				     units, &kf->wh);
		mutex_unlock(&sbi->lock);
	}
	dput(parent);
	kfree(n16);
	if (!ret && (kf->wh.f || journal)) {
		file->private_data = kf;
		return 0;
	}
	kfree(kf);
	return ret;
}

/*
 * The end of a handle in the open period (F-USN-010): when it was the last
 * file opened through a name unlinked meanwhile, that name goes from the
 * volume now (its data reach the core first), or, when it is the file's
 * last name, at the eviction (refs_kns_evict())
 */
static void refs_kns_hend(struct inode *inode, struct file *file,
			  struct refs_whandle *wh)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_hgone *g;
	struct refs_wns_ctx c;
	struct dentry *parent;
	bool goes;
	int ret;

	g = kzalloc(sizeof(*g), GFP_KERNEL);
	mutex_lock(&sbi->lock);
	goes = wh->h && wh->h->deleted && wh->h->count == 1;
	mutex_unlock(&sbi->lock);
	/* the writer may address the file by that name */
	if (goes && g)
		filemap_write_and_wait(inode->i_mapping);
	mutex_lock(&sbi->lock);
	ret = g ? refs_kwr_check(sb) : -ENOMEM;
	if (!ret) {
		do {
			refs_kwr_ctx(sb, &c);
			ret = refs_wns_hclose(sbi->kwr->w.tx, &c, wh,
					      refs_kwr_now(), g);
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
	}
	/* the writer's, or kept between two writers (refs_kwr_free()) */
	refs_wpend_hput(refs_kwr_pend(sbi), wh);
	if (!ret && g->removed) {
		parent = dget_parent(file->f_path.dentry);
		if (d_inode(parent)) {
			refs_kns_mark(d_inode(parent));
			refs_dirlist_free(REFS_I(d_inode(parent))->mirror);
			REFS_I(d_inode(parent))->mirror = NULL;
		}
		dput(parent);
		sbi->kwr->alldirs = sbi->vgen + 1;
		refs_kns_mark(inode);
		if (ri->wpdir == g->dir_id &&
		    refs_name_eq_nocase(sbi->upcase, ri->e.name,
					ri->e.name_len, g->name, g->units)) {
			ri->wpdir = 0;
			/* the name went from the count at its unlink */
			if (inode->i_nlink &&
			    !refs_kns_find_addr(inode, file->f_path.dentry,
						g->dir_id, g->name, g->units))
				refs_kns_no_addr(inode, false);
		}
	}
	if (!ret && g->final)
		ri->pending = true;	/* the delete at the eviction */
	mutex_unlock(&sbi->lock);
	if (ret == -EOPNOTSUPP)
		pr_warn_ratelimited("refs: %pg: not supported yet: the delete of a name unlinked while open; it stays hidden until the unmount\n",
				    sb->s_bdev);
	else if (ret)
		pr_warn_ratelimited("refs: %pg: the end of an open file's handle failed (%d)\n",
				    sb->s_bdev, ret);
	kfree(g);
}

/*
 * The handle's own last record: its reasons with Close (F-WR-032, F-WR-060
 * part 2), as refs-fuse writes it at RELEASE. Not for the last close of a
 * file whose last name went while open: its delete at the eviction
 * writes the file's record (F-USN-009). @last: no other open file.
 */
static void refs_kns_uclose(struct inode *inode, struct refs_wusn_hctx *uh,
			    bool last)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	unsigned int nofs;
	u64 dir;
	int ret;

	if (!uh->reasons)
		return;
	nofs = memalloc_nofs_save();
	mutex_lock(&sbi->lock);
	ret = refs_kwr_check(sb);
	if (!ret && ((ri->pending && last) || !ri->e.name_len))
		ret = -ENOENT;
	if (!ret) {
		refs_kns_addr(inode, &dir);
		refs_kwr_ctx(sb, &c);
		do {
			c.usn_h = uh;
			ret = refs_wns_usn_close(sbi->kwr->w.tx, &c, dir,
						 ri->e.name, ri->e.name_len,
						 refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		if (!ret)
			refs_kns_mark(inode);
	}
	mutex_unlock(&sbi->lock);
	memalloc_nofs_restore(nofs);
	if (ret && ret != -ENOENT && ret != -EROFS)
		pr_warn_ratelimited("refs: %pg: the Close record of an open file failed (%d)\n",
				    sb->s_bdev, ret);
	uh->reasons = 0;
}

/**
 * refs_kns_release() - a file opened on a read-write mount is released:
 *	the end of its handle in the open period (F-USN-010), then its
 *	Close record (the reasons gathered through it)
 * @inode: the file
 * @file: the open file
 */
void refs_kns_release(struct inode *inode, struct file *file)
{
	struct refs_kfile *kf = file->private_data;

	if (!kf)
		return;
	file->private_data = NULL;
	if (kf->wh.f)
		refs_kns_hend(inode, file, &kf->wh);
	/* the open count drops after this (refs_file_release()) */
	refs_kns_uclose(inode, &kf->uh,
			atomic_read(&REFS_I(inode)->nopen) <= 1);
	kfree(kf);
}

/**
 * refs_kns_unote() - a reason of a change through an open file, at the
 *	change (write(2), the first write fault of a mapping)
 * @file: the open file
 * @reason: the reason(s): Data overwrite, Data extend
 *
 * The data reach the core at writeback, which may come after the close
 * and covers whole pages (an append would look like an overwrite there),
 * so the handle's reasons are taken here, as Windows records them at the
 * write call (refs_wns_usn_note()); writeback writes no record
 * (refs_kns_write()). A reason the handle has already costs nothing.
 *
 * Context: may sleep; takes the core lock (under the inode lock for a
 * write(2), under the mmap lock for a fault).
 * Return: 0 or a negative errno (the change is refused).
 */
int refs_kns_unote(struct file *file, u32 reason)
{
	struct refs_wusn_hctx *uh = refs_kns_uh(file);
	struct inode *inode = file_inode(file);
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 dir;
	int ret;

	if (!uh || !reason || (READ_ONCE(uh->reasons) & reason) == reason)
		return 0;
	mutex_lock(&sbi->lock);
	ret = refs_kwr_check(sb);
	if (!ret) {
		refs_kns_addr(inode, &dir);
		refs_kwr_ctx(sb, &c);
		do {
			c.usn_h = uh;
			ret = refs_wns_usn_note(sbi->kwr->w.tx, &c, dir,
						ri->e.name, ri->e.name_len, reason,
						refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		if (!ret)
			refs_kns_mark(inode);
	}
	mutex_unlock(&sbi->lock);
	return ret;
}

/**
 * refs_kns_wnote() - the reasons of a write(2) through @file (F-WR-060,
 *	F-USN-008: bytes below the size "Data overwrite", past it "Data
 *	extend", both 0x3; a write that starts at or past the end only
 *	"Data extend")
 * @file: the open file
 * @pos: where the write starts (after O_APPEND)
 * @len: its length
 *
 * Context: the inode lock held (the size is stable).
 * Return: as refs_kns_unote().
 */
int refs_kns_wnote(struct file *file, loff_t pos, size_t len)
{
	loff_t size = i_size_read(file_inode(file));
	u32 r = 0;

	if (!len)
		return 0;
	if (pos < size)
		r |= REFS_USN_DATA_OVERWRITE;
	if (pos + (loff_t)len > size)
		r |= REFS_USN_DATA_EXTEND;
	return refs_kns_unote(file, r);
}

/**
 * refs_kns_create_open() - open(2) with O_CREAT of a name that does not
 *	exist (atomic_open): the create and the open are one handle
 * @dir: the directory
 * @dentry: the negative dentry
 * @file: the file to open
 *
 * Windows' records of a create through a handle: "File create", the
 * handle's later reasons with it, then all with Close (F-WR-032, F-WR-060
 * part 2: "File create", "Data extend | File create", "Data extend | File
 * create | Close"). The create's reason goes into the new file's handle.
 *
 * Return: 0 or a negative errno.
 */
int refs_kns_create_open(struct inode *dir, struct dentry *dentry,
			 struct file *file)
{
	struct refs_wusn_hctx uh = { 0 }, *fuh;
	int ret;

	ret = refs_kns_new(dir, dentry, false, &uh);
	if (ret)
		return ret;
	file->f_mode |= FMODE_CREATED;
	ret = finish_open(file, dentry, NULL);
	fuh = ret ? NULL : refs_kns_uh(file);
	if (fuh)
		fuh->reasons |= uh.reasons;
	else	/* not opened: the create's Close now */
		refs_kns_uclose(d_inode(dentry), &uh, false);
	return ret;
}

/**
 * refs_kns_evict() - delete a file unlinked while open (FR-017)
 * @inode: the inode, evicted after its last close; its pages are gone
 *
 * The name hidden at the unlink goes now (F-USN-009 for its record). A
 * delete refused before any change (-EOPNOTSUPP: what is not built yet,
 * for example a data table that grew past one level after the unlink)
 * keeps the name hidden and held (EBUSY for a new file of that name) until
 * the unmount, after which the file is back as after a crash (F-WR-082);
 * it does not come back under the running mount (spec 038). Another
 * failure leaves the name back and is logged.
 */
void refs_kns_evict(struct inode *inode)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	unsigned int nofs;
	u64 now = refs_kwr_now(), dir = 0, fdir, fnum;
	u16 units = 0;
	u8 *n16;
	int ret;

	ri->pending = false;
	nofs = memalloc_nofs_save();
	n16 = kmalloc(2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	mutex_lock(&sbi->lock);
	ret = n16 ? refs_kwr_check(sb) : -ENOMEM;
	refs_entry_key(&ri->e, &fdir, &fnum);
	if (!ret)
		ret = refs_wpend_drop(&sbi->kwr->w.pend, fdir, fnum, &dir, n16,
				      &units);
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		c.usn_open_delete = true;
		do {
			refs_wsess_margin_use(&sbi->kwr->w, true);
			ret = refs_wns_unlink(sbi->kwr->w.tx, &c, dir, n16,
					      units, now);
			refs_wsess_margin_use(&sbi->kwr->w, false);
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		/* the listing of its folder must not show the name any more */
		if (!ret)
			sbi->kwr->alldirs = sbi->vgen + 1;
		/* refused before a change: hidden and held until the unmount */
		if (ret == -EOPNOTSUPP &&
		    !refs_wpend_add(&sbi->kwr->w.pend, dir, n16, units, fdir,
				    fnum))
			ret = 1;
	}
	mutex_unlock(&sbi->lock);
	memalloc_nofs_restore(nofs);
	kfree(n16);
	if (ret == 1)
		pr_warn_ratelimited("refs: %pg: not supported yet: the delete of a file unlinked while open; it stays hidden until the unmount\n",
				    sb->s_bdev);
	else if (ret)
		pr_warn_ratelimited("refs: %pg: the delete of a file unlinked while open failed (%d); its name is back\n",
				    sb->s_bdev, ret);
}

/*
 * @inode loses the name (@gdir, @n16) it is addressed by (@gone: of an
 * unlink, or a rename or move over it): another of its names, when it has one
 * (refs_kns_find_addr()).
 *
 * Context: holds the core lock.
 * Return: true when @inode has an address again.
 */
static bool refs_kns_other_addr(struct inode *inode, struct dentry *gone,
				u64 gdir, const u8 *n16, u16 nu)
{
	REFS_I(inode)->wpdir = 0;
	return inode->i_nlink > 1 &&
	       refs_kns_find_addr(inode, gone, gdir, n16, nu);
}

/* unlink and rmdir: in the open transaction, the margin may be used */
static int refs_kns_remove(struct inode *dir, struct dentry *dentry,
			   bool is_dir)
{
	struct super_block *sb = dir->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct inode *inode = d_inode(dentry);
	struct refs_wns_ctx c = {};
	u64 now = refs_kwr_now();
	bool held = false;
	u16 units = 0;
	u8 *n16;
	int ret;

	ret = refs_kns_dir_ok(dir);
	if (!ret && refs_kns_ro_del(inode))
		ret = -EPERM;	/* the read-only attribute (F-WR-120) */
	if (ret)
		return ret;
	n16 = kmalloc(2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!n16)
		return -ENOMEM;
	ret = refs_kns_name(dentry, n16, &units);
	/* another name stays: its data reach the core under this one first */
	if (!ret && !is_dir && inode->i_nlink > 1)
		ret = filemap_write_and_wait(inode->i_mapping);
	if (ret)
		goto out;
	mutex_lock(&sbi->lock);
	ret = refs_kwr_check(sb);
	if (!ret && !is_dir && REFS_I(inode)->kind == REFS_K_REAL &&
	    atomic_read(&REFS_I(inode)->nopen)) {
		refs_kwr_ctx(sb, &c);
		held = refs_wns_hheld(&c, REFS_I(inode)->e.dir_id,
				      REFS_I(inode)->e.file_number,
				      REFS_I(dir)->e.dir_id, n16, units);
	}
	if (held) {
		ret = refs_kns_hhide(dir, inode, n16, units, now);
		mutex_unlock(&sbi->lock);
		goto removed;
	}
	/* without open periods (F-USN-010) the last name is held as before */
	if (!ret && !is_dir && inode->i_nlink == 1 &&
	    REFS_I(inode)->kind == REFS_K_REAL &&
	    atomic_read(&REFS_I(inode)->nopen) && !refs_wns_hperiods(&c)) {
		ret = refs_kns_hide(dir, inode, n16, units, now);
		mutex_unlock(&sbi->lock);
		goto removed;
	}
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		do {
			refs_wsess_margin_use(&sbi->kwr->w, true);
			ret = is_dir ?
			      refs_wns_rmdir(sbi->kwr->w.tx, &c,
					     REFS_I(dir)->e.dir_id, n16, units,
					     now) :
			      refs_wns_unlink(sbi->kwr->w.tx, &c,
					      REFS_I(dir)->e.dir_id, n16, units,
					      now);
			refs_wsess_margin_use(&sbi->kwr->w, false);
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
	}
	if (!ret) {
		refs_kns_mark(dir);
		refs_kns_mark(inode);
	}
	/*
	 * the name the writer addressed it by is gone: the next one found
	 * (@n16 is as the dcache has it, maybe in another case), else none
	 */
	if (!ret && is_dir) {
		refs_kns_no_addr(inode, true);
	} else if (!ret && REFS_I(inode)->wpdir == REFS_I(dir)->e.dir_id &&
		   refs_name_eq_nocase(sbi->upcase, REFS_I(inode)->e.name,
				       REFS_I(inode)->e.name_len, n16, units)) {
		if (!refs_kns_other_addr(inode, dentry, REFS_I(dir)->e.dir_id,
					 n16, units))
			refs_kns_no_addr(inode, inode->i_nlink <= 1);
	}
	mutex_unlock(&sbi->lock);
removed:
	if (!ret) {
		refs_kns_touch(dir);
		inode_set_ctime_current(inode);
		if (is_dir)
			clear_nlink(inode);
		else
			drop_nlink(inode);
	}
out:
	kfree(n16);
	return ret;
}

int refs_kns_unlink(struct inode *dir, struct dentry *dentry)
{
	return refs_kns_remove(dir, dentry, false);
}

int refs_kns_rmdir(struct inode *dir, struct dentry *dentry)
{
	return refs_kns_remove(dir, dentry, true);
}

/*
 * The name @n16 of @ndir that a rename or move replaced names the moved
 * file now (F-WR-124): a target addressed by it is addressed by another
 * of its names (refs_kns_other_addr()); without one it has no address (it
 * goes with the rename), as a folder, which has one name. Kept at the
 * replaced name, its writes would go into the moved file (refs-fuse:
 * fuse-fuzz seed 3758).
 *
 * Context: holds the core lock.
 */
static void refs_kns_replaced(struct inode *target, struct inode *ndir,
			      struct dentry *ndentry, const u8 *n16, u16 nu)
{
	struct refs_inode_info *ti = REFS_I(target);
	u64 adir = ti->wpdir ? ti->wpdir : ti->e.dir_id;

	if (S_ISDIR(target->i_mode)) {
		refs_kns_no_addr(target, true);
		return;
	}
	/* it can have had the name in another case (F-WR-144) */
	if (adir != REFS_I(ndir)->e.dir_id ||
	    !refs_name_eq_nocase(REFS_SB(target->i_sb)->upcase, ti->e.name,
				 ti->e.name_len, n16, nu))
		return;
	if (!refs_kns_other_addr(target, ndentry, REFS_I(ndir)->e.dir_id, n16,
				 nu))
		refs_kns_no_addr(target, target->i_nlink <= 1);
}

/*
 * rename (flags 0 and RENAME_NOREPLACE; the VFS refuses an existing
 * target with RENAME_NOREPLACE); the core replaces an existing target.
 * In the open transaction, as every change; the renamed inode is
 * addressed by its new name from now on.
 */
int refs_kns_rename(REFS_IDMAP_CONST struct mnt_idmap *idmap,
		    struct inode *odir,
		    struct dentry *odentry, struct inode *ndir,
		    struct dentry *ndentry, unsigned int flags)
{
	struct super_block *sb = odir->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct inode *inode = d_inode(odentry), *target = d_inode(ndentry);
	struct refs_wns_ctx c;
	u64 now = refs_kwr_now();
	u16 ou = 0, nu = 0;
	u8 *o16, *n16;
	int ret;

	if (flags & ~RENAME_NOREPLACE)
		return -EINVAL;
	/*
	 * the read-only attribute first, as refs-fuse: a target with it is
	 * not replaced; the renamed or moved entry may have it (F-WR-120)
	 */
	if (target && refs_kns_ro_del(target))
		return -EPERM;
	/* a rename over an open file (owner 2026-12-06, as refs-fuse) */
	if (target && !S_ISDIR(target->i_mode) &&
	    atomic_read(&REFS_I(target)->nopen))
		return -EBUSY;
	ret = refs_kns_dir_ok(odir);
	if (!ret)
		ret = refs_kns_dir_ok(ndir);
	if (ret)
		return ret;
	o16 = kmalloc(6 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!o16)
		return -ENOMEM;
	n16 = o16 + 2 * REFS_NS_NAME_MAX;
	ret = refs_kns_name(odentry, o16, &ou);
	if (!ret)
		ret = refs_kns_name(ndentry, n16, &nu);
	/* dirty data reach the core under the names they were written by */
	if (!ret && S_ISREG(inode->i_mode))
		ret = filemap_write_and_wait(inode->i_mapping);
	if (!ret && target && S_ISREG(target->i_mode))
		ret = filemap_write_and_wait(target->i_mapping);
	if (ret)
		goto out;
	mutex_lock(&sbi->lock);
	ret = refs_kwr_check(sb);
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		do {
			refs_wsess_margin_use(&sbi->kwr->w, true);
			ret = odir == ndir ?
			      refs_wns_rename(sbi->kwr->w.tx, &c,
					      REFS_I(odir)->e.dir_id, o16, ou,
					      n16, nu, now) :
			      refs_wns_move(sbi->kwr->w.tx, &c,
					    REFS_I(odir)->e.dir_id, o16, ou,
					    REFS_I(ndir)->e.dir_id, n16, nu, now);
			refs_wsess_margin_use(&sbi->kwr->w, false);
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
	}
	/*
	 * the writer addresses the renamed inode by its new name; its entry
	 * is read again before its streams are (marked: the commit first,
	 * then refs_kns_refresh() by this address)
	 */
	if (!ret) {
		struct refs_inode_info *ri = REFS_I(inode);

		memcpy(ri->name16, n16, 2 * nu);
		ri->e.name = ri->name16;
		ri->e.name_len = nu;
		ri->wpdir = REFS_I(ndir)->e.dir_id;
		/*
		 * a move of a file with one name: on 3.4 its file ID changes
		 * only by the moved flag, and it keeps its inode number for
		 * the mount (refs_ino_rekey(), as refs-fuse); the entry is
		 * the transaction's view (no commit: no hard-link name)
		 */
		if (odir != ndir && !S_ISDIR(inode->i_mode) &&
		    inode->i_nlink == 1) {
			struct refs_entry ne;
			bool changed;

			if (!refs_kns_lookup(ndir, n16, nu, &ne,
					     n16 + 2 * REFS_NS_NAME_MAX,
					     &changed) && !ne.rec_err)
				refs_ino_rekey(inode, &ne);
		}
		refs_kns_mark(inode);
		refs_kns_mark(odir);
		refs_kns_mark(ndir);
		if (target) {
			refs_kns_mark(target);
			refs_kns_replaced(target, ndir, ndentry, n16, nu);
		}
	}
	mutex_unlock(&sbi->lock);
	if (!ret) {
		refs_kns_touch(odir);
		if (ndir != odir)
			refs_kns_touch(ndir);
		inode_set_ctime_current(inode);
		if (target) {
			if (S_ISDIR(target->i_mode))
				clear_nlink(target);
			else
				drop_nlink(target);
		}
	}
out:
	kfree(o16);
	return ret;
}

/*
 * Does @inode get a cluster for each byte up to its end? On 1.x always, on
 * 3.x when it is not sparse (F-REC-085)
 */
static bool kns_fills(struct inode *inode)
{
	return refs_wsess_fills(&REFS_SB(inode->i_sb)->kwr->w) ||
	       !(REFS_I(inode)->e.rec.attributes & REFS_ATTR_SPARSE);
}

/**
 * refs_kns_waits() - the clusters the growth of @inode waits for
 * @inode: the file
 * @end: its end with the data being accepted; 0: nothing waits any more (it
 *	has all its clusters, or goes)
 *
 * The bytes of the dirty folios do not tell it where a file gets a cluster
 * for each byte up to its end: 100 files of 1000 bytes take 100 clusters of
 * 64 KiB, and one byte far past the end takes all before it. Counted too
 * low, writes are accepted that find no cluster at the writeback, and that
 * ends the writing of the mount.
 *
 * Context: holds the core lock.
 */
void refs_kns_waits(struct inode *inode, u64 end)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	u64 n = 0;

	if (end && kns_fills(inode)) {
		u32 cs = sbi->vol->vbr.cluster_size;

		if (!ri->waits)
			ri->has = div_u64(i_size_read(inode) + cs - 1, cs);
		n = div_u64(end + cs - 1, cs);
		n = n > ri->has ? n - ri->has : 0;
	}
	sbi->waits += n - ri->waits;
	ri->waits = n;
	if (!end) {
		sbi->waits -= ri->over;
		ri->over = 0;
	}
}

/* Is any byte of cluster @c dirty? Then the cluster is counted already */
static bool kns_cluster_dirty(struct inode *inode, u64 c)
{
	u32 cs = REFS_SB(inode->i_sb)->vol->vbr.cluster_size;
	pgoff_t first = (c * cs) >> PAGE_SHIFT;
	pgoff_t end = (c * cs + cs - 1) >> PAGE_SHIFT;
	XA_STATE(xas, &inode->i_mapping->i_pages, first);
	void *folio;

	rcu_read_lock();
	do {
		folio = xas_find_marked(&xas, end, PAGECACHE_TAG_DIRTY);
	} while (xas_retry(&xas, folio));
	rcu_read_unlock();
	return folio;
}

/**
 * refs_kns_waits_at() - the clusters a write within a file waits for
 * @inode: the file
 * @pos: where it writes
 * @len: how much
 *
 * Data in the clusters a file has may take new ones on 3.x: with integrity
 * streams, in shared or compressed clusters, in the holes of a sparse file.
 * Which of them do is only known at the writeback, so each counts, once and
 * whole, however little of it is written. Call it after refs_kns_waits().
 *
 * Context: holds the core lock.
 */
void refs_kns_waits_at(struct inode *inode, u64 pos, u32 len)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	u32 cs = sbi->vol->vbr.cluster_size;
	u64 c, end, has;

	if (!len || refs_wsess_fills(&sbi->kwr->w))
		return;			/* 1.x: in place, no hole here */
	end = div_u64(pos + len - 1, cs);
	has = kns_fills(inode) ? ri->waits ? ri->has :
	      div_u64(i_size_read(inode) + cs - 1, cs) : U64_MAX;
	for (c = div_u64(pos, cs); c <= end && c < has; c++) {
		if (kns_cluster_dirty(inode, c))
			continue;
		ri->over++;
		sbi->waits++;
	}
}

/* @len bytes at @pos are written: the file has the clusters for them */
static void kns_waits_written(struct inode *inode, u64 pos, u32 len)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	u32 cs = sbi->vol->vbr.cluster_size;
	u64 lo, end, n;

	if (!len)
		return;
	lo = div_u64(pos, cs);
	end = div_u64(pos + len - 1, cs) + 1;
	/* those within the file: the first may be from the write before */
	n = ri->waits ? min(end, ri->has) : end;
	if (lo == ri->last)
		lo++;
	ri->last = end - 1;
	if (n > lo) {
		n = min(n - lo, ri->over);
		ri->over -= n;
		sbi->waits -= n;
	}
	if (!ri->waits || end <= ri->has)
		return;
	n = min(end - ri->has, ri->waits);
	ri->has += n;
	ri->waits -= n;
	sbi->waits -= n;
}

/**
 * refs_kns_waits_done() - after a writeback: nothing dirty waits for nothing
 * @inode: the file
 *
 * What was counted twice, or for folios truncated away, ends here.
 */
void refs_kns_waits_done(struct inode *inode)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);

	if (!READ_ONCE(ri->waits) && !READ_ONCE(ri->over))
		return;
	mutex_lock(&sbi->lock);
	if (!atomic_read(&ri->adding) &&
	    !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY))
		refs_kns_waits(inode, 0);
	mutex_unlock(&sbi->lock);
}

/*
 * No room: the dirty data are written back, so that they no longer count
 * with the room for names beside them, and the caller asks again. Holds
 * neither the core lock nor a folio.
 */
bool refs_kns_room_wait(struct super_block *sb)
{
	if (!READ_ONCE(REFS_SB(sb)->waits))
		return false;
	try_to_writeback_inodes_sb(sb, WB_REASON_FS_FREE_SPACE);
	return true;
}

/**
 * refs_kns_waiting() - the clusters accepted data still waits for
 * @sbi: the mount, with a writer
 *
 * On 3.x never less than the dirty bytes take (T018, refs_kresv_need()).
 *
 * Context: holds the core lock.
 * Return: the number of clusters.
 */
u64 refs_kns_waiting(struct refs_sb_info *sbi)
{
	struct refs_kwr *k = sbi->kwr;

	if (refs_wsess_fills(&k->w))
		return sbi->waits;
	return max(sbi->waits,
		   refs_kresv_need(atomic64_read(&k->dirty), 0,
				   sbi->vol->vbr.cluster_size, 0));
}

static void kns_ask(struct refs_sb_info *sbi, u64 bytes,
		    struct refs_wsess_ask *q)
{
	q->waits = refs_kns_waiting(sbi);
	q->data = q->waits +
		  refs_kresv_need(0, bytes, sbi->vol->vbr.cluster_size, 0);
}

/*
 * As refs-fuse (037 FR-015): the allocator must have room for the change and
 * its metadata, and for the dirty data not yet written back (the
 * reservations). When it has not and the open transaction holds changes, it
 * commits first (what it freed comes back) and asks again. Returns 0,
 * -ENOSPC, -EIO when that commit failed, or refs_kwr_check()'s error.
 */
static int kns_room(struct super_block *sb, u64 bytes, struct refs_wsess_ask *q)
{
	struct refs_kwr *k = REFS_SB(sb)->kwr;
	int ret;

	ret = refs_kwr_check(sb);
	if (ret)
		return ret;
	kns_ask(REFS_SB(sb), bytes, q);
	if (refs_wsess_room(&k->w, q))
		return 0;
	/*
	 * the open transaction holds what it freed (pages and clusters come
	 * back at its checkpoint, F-WR-051): commit, then ask again (with
	 * changes batched a tidy-up of thousands of names filled the first
	 * metadata container with held pages)
	 */
	if (!k->w.changed || k->w.poisoned || refs_kwr_commit(sb) ||
	    k->w.poisoned)
		return refs_wsess_no_room(&k->w);
	kns_ask(REFS_SB(sb), bytes, q);
	return refs_wsess_room(&k->w, q) ? 0 : refs_wsess_no_room(&k->w);
}

/**
 * refs_kns_space() - may @bytes of new data be accepted (FR-013)
 * @sb: the super block
 * @bytes: the data; 0 for a new name
 *
 * Context: holds the core lock.
 * Return: as kns_room().
 */
int refs_kns_space(struct super_block *sb, u64 bytes)
{
	struct refs_wsess_ask q = {};

	return kns_room(sb, bytes, &q);
}

/**
 * refs_kns_space_file() - may a file be written or grown
 * @inode: the file
 * @end: where the change ends
 * @bytes: the data written, 0 when only the size changes
 *
 * A file that is not sparse needs all clusters up to @end. Where only data
 * past the end takes clusters (1.x), an overwrite needs no room (spec 057
 * FR-023).
 *
 * Context: holds the core lock.
 * Return: as kns_room().
 */
int refs_kns_space_file(struct inode *inode, u64 end, u64 bytes)
{
	struct refs_wsess_ask q = {
		.file = true, .has = i_size_read(inode), .end = end,
		.sparse = REFS_I(inode)->e.rec.attributes & REFS_ATTR_SPARSE };

	return kns_room(inode->i_sb, bytes, &q);
}

/**
 * refs_kns_write() - write file data through the core (writeback)
 * @inode: the file
 * @pos: where
 * @data: the bytes
 * @len: their number
 *
 * The core call refs-fuse makes for write(2) (035 through 034's
 * refs_wns_write(): plain data in place, integrity data copy on write),
 * without the change journal: the reasons went to the handle that wrote
 * at the write (refs_kns_unote()); here whole pages come, maybe after the
 * close, and in page order.
 *
 * Context: may sleep; takes the core lock.
 * Return: 0 or a negative errno.
 */
int refs_kns_write(struct inode *inode, loff_t pos, const void *data, u32 len)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	unsigned int nofs;
	u64 dir;
	int ret;

	nofs = memalloc_nofs_save();
	mutex_lock(&sbi->lock);
	/*
	 * unlinked before its data were written, and held: they go with it,
	 * and must not fail the sync of the volume
	 */
	if (ri->wgone) {
		refs_kns_waits(inode, 0);
		mutex_unlock(&sbi->lock);
		memalloc_nofs_restore(nofs);
		return 0;
	}
	refs_kns_addr(inode, &dir);
	ret = refs_kwr_check(sb);
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		do {
			c.usn = NULL;
			ret = refs_wns_write(sbi->kwr->w.tx, &c, dir, ri->e.name,
					     ri->e.name_len, pos, data, len,
					     refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		if (ret == -EAGAIN)
			ret = -EIO;
		ret = refs_kwr_done(sb, ret, len);
		if (!ret) {
			refs_kns_mark(inode);
			kns_waits_written(inode, pos, len);
		} else {
			refs_kns_waits(inode, 0);	/* the data are lost */
		}
	}
	mutex_unlock(&sbi->lock);
	memalloc_nofs_restore(nofs);
	return ret;
}

static bool refs_kns_wsl(struct super_block *sb);
static int refs_kns_wsl_set(REFS_IDMAP_CONST struct mnt_idmap *idmap,
			    struct inode *inode, const struct iattr *attr);

/*
 * setattr (FR-016, 037 FR-014): size and times through the core; a mode
 * change maps to the read-only attribute as refs-fuse's
 * (refs_wns_chmod_attr(): the owner's write bit of a file; other mode
 * changes EPERM); an owner change that changes something is EPERM. A size
 * change through an open file (ftruncate, O_TRUNC: ATTR_FILE) joins that
 * file's reasons (F-WR-032 rewrite: "Data truncation", then with "Data
 * extend", then with Close), one by path is a path operation; the times a
 * size change sets itself (ATTR_MTIME without ATTR_MTIME_SET) are the
 * core's, as SetLength's (F-USN-008: no "Basic info change")
 */
int refs_kns_setattr(REFS_IDMAP_CONST struct mnt_idmap *idmap,
		     struct dentry *dentry,
		     struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	u64 wt, at, *pw = NULL, *pa = NULL, dir;
	struct refs_wusn_hctx *uh = NULL;
	struct iattr wattr = {};
	struct refs_wns_ctx c;
	bool stimes = true;
	bool chmod, wsl;
	u32 nattr;
	int ret;

	ret = setattr_prepare(idmap, dentry, attr);
	if (ret)
		return ret;
	chmod = (attr->ia_valid & ATTR_MODE) &&
		(attr->ia_mode & 07777) != (inode->i_mode & 07777);
	if (chmod && inode == d_inode(sb->s_root))
		return -EPERM;
	/*
	 * the owner compared as the mount shows it: through an idmapped
	 * mount (spec 092) ia_vfsuid is in the mount's view, not the
	 * volume's; with -o wsl on 3.14 owner, group and mode go into WSL's
	 * EAs instead (spec 050 FR-019)
	 */
	wsl = refs_kns_wsl(sb) && inode != d_inode(sb->s_root) &&
	      !refs_entry_is_link(&ri->e);
	if (!wsl && (i_uid_needs_update(idmap, attr, inode) ||
		     i_gid_needs_update(idmap, attr, inode)))
		return -EPERM;
	if (wsl) {
		wattr.ia_valid = (chmod ? ATTR_MODE : 0) |
			(i_uid_needs_update(idmap, attr, inode) ? ATTR_UID : 0) |
			(i_gid_needs_update(idmap, attr, inode) ? ATTR_GID : 0);
		wattr.ia_mode = attr->ia_mode;
		wattr.ia_vfsuid = attr->ia_vfsuid;
		wattr.ia_vfsgid = attr->ia_vfsgid;
		chmod = false;	/* no read-only attribute from the mode */
	}
	if (ri->kind != REFS_K_REAL)
		return -EPERM;
	if ((attr->ia_valid & ATTR_SIZE) && !S_ISREG(inode->i_mode))
		return -EINVAL;
	/* the read-only attribute: size and times stay (2026-12-07) */
	if ((attr->ia_valid & (ATTR_SIZE | ATTR_MTIME | ATTR_ATIME)) &&
	    refs_kns_ro(inode))
		return -EPERM;
	if (attr->ia_valid & (ATTR_SIZE | ATTR_MTIME_SET | ATTR_ATIME_SET)) {
		/*
		 * the dirty folios first: the core's size is the written one,
		 * and their writeback sets the times (cp -p, tar)
		 */
		ret = filemap_write_and_wait(inode->i_mapping);
		if (ret)
			return ret;
	}
	if (attr->ia_valid & ATTR_SIZE) {
		if (attr->ia_valid & ATTR_FILE)
			uh = refs_kns_uh(attr->ia_file);
		/* the size change sets them (data_op(), F-WR-063) */
		if (!(attr->ia_valid & (ATTR_MTIME_SET | ATTR_ATIME)))
			stimes = false;
	}
	if (stimes && (attr->ia_valid & ATTR_MTIME)) {
		wt = (u64)attr->ia_mtime.tv_sec * 10000000ULL +
		     attr->ia_mtime.tv_nsec / 100 + 116444736000000000ULL;
		pw = &wt;
	}
	if (stimes && (attr->ia_valid & ATTR_ATIME)) {
		at = (u64)attr->ia_atime.tv_sec * 10000000ULL +
		     attr->ia_atime.tv_nsec / 100 + 116444736000000000ULL;
		pa = &at;
	}
	mutex_lock(&sbi->lock);
	refs_kns_addr(inode, &dir);
	ret = refs_kwr_check(sb);
	/* the refusals first (037 FR-014) */
	nattr = ri->e.rec.attributes;
	if (!ret && chmod)
		ret = refs_wns_chmod_attr(S_ISDIR(inode->i_mode),
					  ri->e.rec.attributes,
					  inode->i_mode & 07777,
					  attr->ia_mode & 07777, &nattr);
	if (!ret && (attr->ia_valid & ATTR_SIZE) &&
	    attr->ia_size > i_size_read(inode))
		ret = refs_kns_space_file(inode, attr->ia_size, 0);
	if (!ret && (attr->ia_valid & ATTR_SIZE)) {
		refs_kwr_ctx(sb, &c);
		do {
			c.usn_h = uh;
			refs_wsess_margin_use(&sbi->kwr->w,
					      attr->ia_size < i_size_read(inode));
			ret = refs_wns_setsize(sbi->kwr->w.tx, &c, dir,
					       ri->e.name, ri->e.name_len,
					       attr->ia_size, refs_kwr_now());
			refs_wsess_margin_use(&sbi->kwr->w, false);
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		if (!ret)
			refs_kns_waits(inode, 0);	/* all of it has a place */
	}
	if (!ret && (pw || pa) && inode != d_inode(sb->s_root)) {
		refs_kwr_ctx(sb, &c);
		do {
			ret = refs_wns_settimes(sbi->kwr->w.tx, &c, dir,
						ri->e.name, ri->e.name_len, NULL,
						pw, pa, refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
	}
	if (!ret && nattr != ri->e.rec.attributes) {
		refs_kwr_ctx(sb, &c);
		do {
			ret = refs_wns_setattr(sbi->kwr->w.tx, &c, dir,
					       ri->e.name, ri->e.name_len, nattr,
					       refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		if (!ret)
			ri->e.rec.attributes = nattr;
	}
	if (!ret && wsl && wattr.ia_valid)
		ret = refs_kns_wsl_set(idmap, inode, &wattr);
	if (!ret)
		refs_kns_mark(inode);
	mutex_unlock(&sbi->lock);
	if (ret)
		return ret;
	if (attr->ia_valid & ATTR_SIZE)
		truncate_setsize(inode, attr->ia_size);
	setattr_copy(idmap, inode, attr);
	return 0;
}

/* link (FR-016): a second name, in the open transaction */
int refs_kns_link(struct dentry *old, struct inode *dir, struct dentry *dentry)
{
	struct inode *inode = d_inode(old);
	struct super_block *sb = dir->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 now = refs_kwr_now(), from;
	u16 units = 0;
	u8 *n16;
	int ret;

	ret = refs_kns_dir_ok(dir);
	if (!ret && (ri->kind != REFS_K_REAL || S_ISDIR(inode->i_mode)))
		ret = -EPERM;
	if (ret)
		return ret;
	n16 = kmalloc(2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!n16)
		return -ENOMEM;
	ret = refs_kns_name(dentry, n16, &units);
	if (!ret)
		ret = filemap_write_and_wait(inode->i_mapping);
	if (ret)
		goto out;
	mutex_lock(&sbi->lock);
	refs_kns_addr(inode, &from);
	ret = refs_kns_space(sb, 0);	/* a new name (037 FR-015) */
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		do {
			ret = refs_wns_link(sbi->kwr->w.tx, &c, from, ri->e.name,
					    ri->e.name_len, REFS_I(dir)->e.dir_id,
					    n16, units, now);
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
	}
	/* a second name turns the record into references (F-NS-019) */
	if (!ret) {
		refs_kns_mark(inode);
		refs_kns_mark(dir);
	}
	mutex_unlock(&sbi->lock);
	if (!ret) {
		refs_kns_touch(dir);
		inode_set_ctime_current(inode);
		inc_nlink(inode);
		ihold(inode);
		d_instantiate(dentry, inode);
	}
out:
	kfree(n16);
	return ret;
}

/**
 * refs_kns_refresh() - an inode's entry looked up again by its address
 * @inode: a REFS_K_REAL inode of a read-write mount
 *
 * Before its stream opens: a commit may have moved the record (a second
 * name makes every name a reference, F-NS-019), so the entry is the one a
 * lookup of (wpdir, name) gives now, as on a fresh mount. Left as it is
 * when the lookup fails.
 *
 * Context: holds the core lock.
 */
void refs_kns_refresh(struct inode *inode)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_entry e;
	u8 *buf;

	if (ri->kind != REFS_K_REAL || !ri->wpdir || !ri->e.name ||
	    !ri->e.name_len)
		return;
	buf = kmalloc(4 * REFS_NS_NAME_MAX, GFP_NOFS);
	if (!buf)
		return;
	memcpy(buf, ri->e.name, 2 * ri->e.name_len);
	if (!refs_ns_lookup(sbi->ns, ri->wpdir, buf, ri->e.name_len, &e,
			    buf + 2 * REFS_NS_NAME_MAX) && !e.rec_err)
		refs_kns_set_entry(inode, &e);
	kfree(buf);
}

/**
 * refs_kns_prepare_read() - before reading an inode's streams or record
 * @inode: a REFS_K_REAL inode
 *
 * The open changes commit first when @inode changed in them, and the entry
 * is the volume's now (as refs_stream_get()).
 *
 * Context: holds the core lock.
 */
void refs_kns_prepare_read(struct inode *inode)
{
	if (!REFS_SB(inode->i_sb)->kwr)
		return;
	refs_kns_settle(inode);
	refs_kns_refresh(inode);
}

/**
 * refs_kns_stream_set() - setxattr and removexattr of user.<stream> (T009)
 * @inode: the file or directory
 * @sname: the stream name (without "user.")
 * @value: the whole new content, NULL to delete the stream
 * @size: its length
 * @flags: XATTR_CREATE, XATTR_REPLACE
 *
 * The core calls refs-fuse makes (035 refs_wns_stream_write() and
 * refs_wns_stream_delete()), with its checks.
 *
 * Return: 0 or a negative errno.
 */
int refs_kns_stream_set(struct inode *inode, const char *sname,
			const void *value, size_t size, int flags)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 dir, len;
	u16 su = 0, fu;
	size_t u = 0;
	u8 *sn16;
	int ret;

	if (ri->kind != REFS_K_REAL || sbi->opts.mode == REFS_MAP_NONE)
		return -EOPNOTSUPP;
	if (refs_kns_ro(inode))
		return -EPERM;	/* the read-only attribute (2026-12-07) */
	if (value && size > REFS_MAP_XATTR_MAX)
		return -E2BIG;
	sn16 = kmalloc(4 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!sn16)
		return -ENOMEM;
	ret = refs_display_to_utf16(sname, strlen(sname), sn16,
				    REFS_NS_NAME_MAX, &u);
	if (ret)
		ret = ret == -ENAMETOOLONG ? ret : -EINVAL;
	else if (!u)
		ret = -EINVAL;
	if (ret)
		goto out;
	su = (u16)u;
	mutex_lock(&sbi->lock);
	ret = refs_kwr_check(sb);
	if (!ret && value && (flags & (XATTR_CREATE | XATTR_REPLACE))) {
		int fr;

		refs_kns_prepare_read(inode);
		fr = refs_find_stream(sbi, &ri->e, sname, strlen(sname),
				      sn16 + 2 * REFS_NS_NAME_MAX, &fu, &len);
		if ((flags & XATTR_CREATE) && !fr)
			ret = -EEXIST;
		else if ((flags & XATTR_REPLACE) && fr == -ENOENT)
			ret = -ENODATA;
	}
	if (!ret && value)
		ret = refs_kns_space(sb, size);
	if (!ret) {
		refs_kns_addr(inode, &dir);
		refs_kwr_ctx(sb, &c);
		do {
			ret = value ?
			      refs_wns_stream_write(sbi->kwr->w.tx, &c, dir,
						    ri->e.name, ri->e.name_len,
						    sn16, su, value, size,
						    refs_kwr_now()) :
			      refs_wns_stream_delete(sbi->kwr->w.tx, &c, dir,
						     ri->e.name, ri->e.name_len,
						     sn16, su, refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		if (ret == -EAGAIN)
			ret = -EIO;
		if (ret == -EOPNOTSUPP)
			pr_warn_ratelimited("refs: %pg: not supported yet: this change on this entry\n",
					    sb->s_bdev);
		ret = refs_kwr_done(sb, ret, value ? size : 0);
		if (!ret)
			refs_kns_mark(inode);
	}
	mutex_unlock(&sbi->lock);
	if (!value && ret == -ENOENT)
		ret = -ENODATA;
	if (!ret)
		inode_set_ctime_current(inode);
out:
	kfree(sn16);
	return ret;
}

/**
 * refs_kns_attrib_set() - setxattr of an attribute xattr (FR-012 of 037)
 * @inode: the file or directory
 * @a: enum refs_map_attrib, refs_map_attrib_of()
 * @value: the value (1 byte for system.dos_attrib, else 4)
 * @size: its length
 *
 * Return: 0 or a negative errno.
 */
int refs_kns_attrib_set(struct inode *inode, int a, const void *value,
			size_t size)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	const u8 *b = value;
	struct refs_wns_ctx c;
	u64 dir;
	u32 v;
	int ret;

	if (ri->kind != REFS_K_REAL || inode == d_inode(sb->s_root))
		return -EPERM;
	if (!value || size != (a == REFS_MAP_DOS ? 1U : 4U))
		return -EINVAL;
	mutex_lock(&sbi->lock);
	ret = refs_kwr_check(sb);
	if (!ret) {
		refs_kns_prepare_read(inode);
		if (a == REFS_MAP_DOS)
			v = (ri->e.rec.attributes & ~0xFFU) | b[0];
		else if (a == REFS_MAP_NTFS)
			memcpy(&v, b, 4);
		else
			v = (u32)b[0] << 24 | (u32)b[1] << 16 |
			    (u32)b[2] << 8 | b[3];
		refs_kns_addr(inode, &dir);
		refs_kwr_ctx(sb, &c);
		do {
			ret = refs_wns_setattr(sbi->kwr->w.tx, &c, dir,
					       ri->e.name, ri->e.name_len, v,
					       refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		/* the read-only attribute shows as the write bits (chmod) */
		if (!ret && S_ISREG(inode->i_mode) &&
		    ((v ^ ri->e.rec.attributes) & 1))
			inode->i_mode = v & 1 ? inode->i_mode & ~0222 :
					inode->i_mode |
					(0222 & ~sbi->opts.fmask);
		if (!ret) {
			ri->e.rec.attributes = v;
			refs_kns_mark(inode);
		}
	}
	mutex_unlock(&sbi->lock);
	if (!ret)
		inode_set_ctime_current(inode);
	return ret;
}

/*
 * The EA changes @ops of @inode in one core call (spec 050 FR-018), as
 * refs-fuse's
 */
static int refs_kns_ea_ops(struct inode *inode, const struct refs_wea_op *ops,
			   u32 n, u64 bytes)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 dir;
	int ret;

	ret = refs_kwr_check(sb);
	if (!ret)
		ret = refs_kns_space(sb, bytes);
	if (ret)
		return ret;
	refs_kns_addr(inode, &dir);
	refs_kwr_ctx(sb, &c);
	do {
		ret = refs_wns_ea_set(sbi->kwr->w.tx, &c, dir, ri->e.name,
				      ri->e.name_len, ops, n, refs_kwr_now());
	} while (refs_kns_again(sb, ret, &c));
	if (ret == -EAGAIN)
		ret = -EIO;
	ret = refs_kwr_done(sb, ret, 0);
	if (!ret)
		refs_kns_mark(inode);
	return ret;
}

/**
 * refs_kns_ea_set() - setxattr and removexattr of system.refs_ea.<NAME>
 *	(spec 050 T012, FR-004, FR-005)
 * @idmap: the mount's idmap
 * @inode: the file or directory
 * @ea: the EA name (without "system.refs_ea.")
 * @value: the value, NULL to remove (an empty one removes too)
 * @size: its length
 * @flags: XATTR_CREATE, XATTR_REPLACE
 *
 * Only the owner or a caller with CAP_FOWNER (the system. namespace
 * leaves the check to the file system). 3.4 and 3.7 refuse with
 * EOPNOTSUPP before anything is written (F-WR-080). The root directory
 * has no name to change it by: EOPNOTSUPP.
 *
 * Return: 0 or a negative errno.
 */
int refs_kns_ea_set(REFS_IDMAP_CONST struct mnt_idmap *idmap,
		    struct inode *inode, const char *ea, const void *value,
		    size_t size, int flags)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wea_op op = {
		.name = (const u8 *)ea, .nlen = strlen(ea), .val = value,
		.vlen = value ? size : 0,
		.xflags = flags & (XATTR_CREATE | XATTR_REPLACE),
	};
	int ret;

	if (ri->kind != REFS_K_REAL || inode == d_inode(sb->s_root))
		return -EOPNOTSUPP;
	if (!inode_owner_or_capable(idmap, inode))
		return -EPERM;
	if (value && size > REFS_WEA_VAL_MAX)
		return -E2BIG;
	if (!value)
		op.xflags = 0;	/* removexattr: a missing name is ENODATA */
	mutex_lock(&sbi->lock);
	refs_kns_prepare_read(inode);
	ret = refs_kns_ea_ops(inode, &op, 1, op.vlen);
	if (ret == -EOPNOTSUPP)
		pr_warn_ratelimited("refs: %pg: not supported: this EA change on this entry\n",
				    sb->s_bdev);
	mutex_unlock(&sbi->lock);
	if (!ret)
		inode_set_ctime_current(inode);
	return ret;
}

/*
 * The xattr flags against the entry's reparse point, and a new one only
 * with a tag that keeps the inode's type (refs_kns_reparse_set())
 */
static int refs_kns_reparse_new_ok(struct inode *inode, const void *value,
				   size_t size, int flags)
{
	bool has = refs_entry_tag(&REFS_I(inode)->e) != 0;
	__le32 tag;

	if (!value)
		return 0;
	if ((flags & XATTR_CREATE) && has)
		return -EEXIST;
	if ((flags & XATTR_REPLACE) && !has)
		return -ENODATA;
	if (has || S_ISDIR(inode->i_mode))
		return 0;
	if (size < 4 || !S_ISREG(inode->i_mode))
		return -EOPNOTSUPP;
	/* the type the new tag gives a file */
	memcpy(&tag, value, sizeof(tag));
	return refs_tag_ftype(le32_to_cpu(tag), false) == REFS_FT_REG ?
	       0 : -EOPNOTSUPP;
}

/**
 * refs_kns_reparse_set() - setxattr and removexattr of system.refs_reparse
 *	(spec 051 T011, FR-008 to FR-010)
 * @inode: the file or directory
 * @value: the new reparse buffer, NULL to remove the reparse point
 * @size: its length
 * @flags: XATTR_CREATE (only an entry without one), XATTR_REPLACE (only
 *	an entry with one)
 *
 * Only a caller with CAP_SYS_ADMIN (Windows needs an administrator for
 * these tags, F-REC-088); not on links and junctions, whose interfaces are
 * symlink(2) and unlink; not on the root directory (no name to change it
 * by). A new reparse point on an entry that has none (F-WR-134 R-1, R-9)
 * only with a tag that keeps the inode's Linux type: on a directory any
 * tag, on a regular file a tag shown as a regular file. A tag that would
 * turn a live inode into a symlink, FIFO, socket or device is refused
 * (its dentries and open files would hold the wrong type).
 *
 * Return: 0 or a negative errno (refs_wns_reparse_set()).
 */
int refs_kns_reparse_set(struct inode *inode, const void *value, size_t size,
			 int flags)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 dir;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (ri->kind != REFS_K_REAL || inode == d_inode(sb->s_root) ||
	    refs_entry_is_link(&ri->e))
		return -EOPNOTSUPP;
	if (value && size > REFS_WRP_MAX)
		return -E2BIG;
	mutex_lock(&sbi->lock);
	refs_kns_prepare_read(inode);
	ret = refs_kns_reparse_new_ok(inode, value, size, flags);
	if (!ret)
		ret = refs_kwr_check(sb);
	if (!ret)
		ret = refs_kns_space(sb, value ? size : 0);
	if (!ret) {
		refs_kns_addr(inode, &dir);
		refs_kwr_ctx(sb, &c);
		do {
			ret = refs_wns_reparse_set(sbi->kwr->w.tx, &c, dir,
						   ri->e.name, ri->e.name_len,
						   value, value ? size : 0,
						   refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		if (ret == -EAGAIN)
			ret = -EIO;
		ret = refs_kwr_done(sb, ret, 0);
		if (!ret)
			refs_kns_mark(inode);
	}
	mutex_unlock(&sbi->lock);
	return ret;
}

/* Attribute 0x8000: the file has integrity streams (F-WR-075) */
#define KNS_ATTR_INTEGRITY	0x8000

/**
 * refs_kns_integrity_set() - system.refs_integrity: "1" turns a file's
 *	integrity streams on, "0" off (2.4, F-WR-075)
 * @inode: a regular file
 * @value: "0" or "1"
 * @size: 1
 *
 * Only a caller with CAP_SYS_ADMIN (Set-FileIntegrity needs an
 * administrator); the file's dirty pages are written first, then the core
 * switches the rows in place (refs_wns_integrity()). Folders are refused
 * (not built); the core refuses what the facts do not state.
 *
 * Return: 0 or a negative errno (refs_wns_integrity()).
 */
int refs_kns_integrity_set(struct inode *inode, const void *value,
			   size_t size)
{
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	const char *v = value;
	struct refs_wns_ctx c;
	u64 dir;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!value || size != 1 || (v[0] != '0' && v[0] != '1'))
		return -EINVAL;
	if (ri->kind != REFS_K_REAL || !S_ISREG(inode->i_mode) ||
	    refs_entry_is_link(&ri->e))
		return -EOPNOTSUPP;
	ret = filemap_write_and_wait(inode->i_mapping);
	if (ret)
		return ret;
	mutex_lock(&sbi->lock);
	refs_kns_prepare_read(inode);
	ret = refs_kwr_check(sb);
	if (!ret) {
		refs_kns_addr(inode, &dir);
		refs_kwr_ctx(sb, &c);
		do {
			ret = refs_wns_integrity(sbi->kwr->w.tx, &c, dir,
						 ri->e.name, ri->e.name_len,
						 v[0] == '1', refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		if (ret == -EAGAIN)
			ret = -EIO;
		ret = refs_kwr_done(sb, ret, 0);
		if (!ret) {
			if (v[0] == '1')
				ri->e.rec.attributes |= KNS_ATTR_INTEGRITY;
			else
				ri->e.rec.attributes &=
					~(u32)KNS_ATTR_INTEGRITY;
			refs_kns_mark(inode);
		}
	}
	mutex_unlock(&sbi->lock);
	return ret;
}

/*
 * The $LX EAs of a setattr with -o wsl (spec 050 FR-019, F-FEAT-058). The
 * version is read under the lock: a commit of another task frees sbi->vol
 * and opens it again (the FIEMAP use-after-free pattern, c3fbed4).
 */
static bool refs_kns_wsl(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	const struct refs_wpolicy_feat *fp;
	bool wsl;

	if (!sbi->opts.wsl)
		return false;
	mutex_lock(&sbi->lock);
	wsl = !refs_wpolicy_feat_get(refs_wver_key(&sbi->vol->vbr), &fp) &&
	      fp->ea_wsl;
	mutex_unlock(&sbi->lock);
	return wsl;
}

/*
 * chmod and chown with -o wsl on 3.14: $LXMOD (the full st_mode), then
 * $LXUID and $LXGID (the volume's IDs, through the mount's idmap), in one
 * call (F-WR-080: a chmod then chown appends $LXMOD then $LXUID)
 */
static int refs_kns_wsl_set(REFS_IDMAP_CONST struct mnt_idmap *idmap,
			    struct inode *inode, const struct iattr *attr)
{
	struct refs_wea_op ops[3];
	__le32 v[3];
	u32 n = 0, i;

	if (attr->ia_valid & ATTR_MODE) {
		v[n] = cpu_to_le32((inode->i_mode & S_IFMT) |
				   (attr->ia_mode & 07777));
		ops[n] = (struct refs_wea_op){ .name = (const u8 *)"$LXMOD",
					       .nlen = 6 };
		n++;
	}
	if (attr->ia_valid & ATTR_UID) {
		kuid_t k = from_vfsuid(idmap, i_user_ns(inode),
				       attr->ia_vfsuid);

		if (!uid_valid(k))
			return -EINVAL;
		v[n] = cpu_to_le32(from_kuid(&init_user_ns, k));
		ops[n] = (struct refs_wea_op){ .name = (const u8 *)"$LXUID",
					       .nlen = 6 };
		n++;
	}
	if (attr->ia_valid & ATTR_GID) {
		kgid_t k = from_vfsgid(idmap, i_user_ns(inode),
				       attr->ia_vfsgid);

		if (!gid_valid(k))
			return -EINVAL;
		v[n] = cpu_to_le32(from_kgid(&init_user_ns, k));
		ops[n] = (struct refs_wea_op){ .name = (const u8 *)"$LXGID",
					       .nlen = 6 };
		n++;
	}
	if (!n)
		return 0;
	for (i = 0; i < n; i++) {
		ops[i].val = (const u8 *)&v[i];
		ops[i].vlen = 4;
	}
	return refs_kns_ea_ops(inode, ops, n, 0);
}

/*
 * fallocate PUNCH_HOLE | KEEP_SIZE and ZERO_RANGE (spec 052 FR-009,
 * F-FEAT-073 S-4; F-WR-135): the core's refs_wns_punch(), built for files
 * with stream snapshots in the forms Windows writes and for every
 * uncompressed file (FSCTL_SET_ZERO_DATA's rules: a sparse file gets a
 * hole, a file that is not sparse keeps its clusters as unwritten rows);
 * a compressed file refuses with -EOPNOTSUPP. The dirty folios go first
 * (the core reads the file), the zeroed range leaves the page cache after.
 */
static long refs_kns_punch(struct file *file, loff_t off, loff_t len)
{
	struct inode *inode = file_inode(file);
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	u64 dir;
	int ret;

	inode_lock(inode);
	ret = refs_kns_ro(inode) ? -EPERM : file_modified(file);
	if (!ret)
		ret = filemap_write_and_wait(inode->i_mapping);
	if (ret)
		goto unlock;
	mutex_lock(&sbi->lock);
	refs_kns_addr(inode, &dir);
	ret = refs_kns_space(sb, 0);
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		do {
			c.usn_h = refs_kns_uh(file);
			ret = refs_wns_punch(sbi->kwr->w.tx, &c, dir,
					     ri->e.name, ri->e.name_len, off,
					     len, refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		if (!ret)
			refs_kns_mark(inode);
	}
	mutex_unlock(&sbi->lock);
	if (!ret) {
		truncate_pagecache_range(inode, off, off + len - 1);
		inode_set_mtime_to_ts(inode, inode_set_ctime_current(inode));
	}
unlock:
	inode_unlock(inode);
	return ret;
}

/**
 * refs_kns_fallocate() - fallocate (T016) as refs-fuse's (035)
 * @file: the open file
 * @mode: 0, PUNCH_HOLE with KEEP_SIZE (spec 052), or ZERO_RANGE with or
 *	without KEEP_SIZE (F-WR-135); others are -EOPNOTSUPP
 * @off: the start
 * @len: the length
 *
 * Mode 0 past the end sets the size to the end (the core's
 * refs_wns_setsize(), as a truncate up); within the size it changes
 * nothing. A punch and a zero range go to refs_kns_punch() (the part
 * inside the size); a zero range without KEEP_SIZE then grows the size
 * as mode 0 (the new bytes read as zeros).
 *
 * Return: 0 or a negative errno.
 */
long refs_kns_fallocate(struct file *file, int mode, loff_t off, loff_t len)
{
	struct inode *inode = file_inode(file);
	struct super_block *sb = inode->i_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_wns_ctx c;
	loff_t end;
	u64 dir;
	int ret;

	if (mode && mode != (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE) &&
	    mode != FALLOC_FL_ZERO_RANGE &&
	    mode != (FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE))
		return -EOPNOTSUPP;
	if (off < 0 || len <= 0 || check_add_overflow(off, len, &end) ||
	    end > inode->i_sb->s_maxbytes)
		return -EINVAL;
	if (ri->kind != REFS_K_REAL || !S_ISREG(inode->i_mode))
		return -EOPNOTSUPP;
	if (mode && off < i_size_read(inode)) {
		ret = refs_kns_punch(file, off, len);
		if (ret)
			return ret;
	}
	if (mode != FALLOC_FL_ZERO_RANGE && mode)
		return 0;
	inode_lock(inode);
	ret = refs_kns_ro(inode) ? -EPERM : file_modified(file);
	if (ret || end <= i_size_read(inode))
		goto unlock;
	/* the dirty folios first: the core's size is the written one */
	ret = filemap_write_and_wait(inode->i_mapping);
	if (ret)
		goto unlock;
	mutex_lock(&sbi->lock);
	refs_kns_addr(inode, &dir);
	ret = refs_kns_space_file(inode, end, 0);
	if (!ret) {
		refs_kwr_ctx(sb, &c);
		do {
			/* "Data extend" through the file (as refs-fuse) */
			c.usn_h = refs_kns_uh(file);
			ret = refs_wns_setsize(sbi->kwr->w.tx, &c, dir,
					       ri->e.name, ri->e.name_len, end,
					       refs_kwr_now());
		} while (refs_kns_again(sb, ret, &c));
		ret = refs_kns_done(sb, ret);
		if (!ret)
			refs_kns_mark(inode);
	}
	mutex_unlock(&sbi->lock);
	if (!ret) {
		i_size_write(inode, end);
		inode_set_mtime_to_ts(inode, inode_set_ctime_current(inode));
	}
unlock:
	inode_unlock(inode);
	return ret;
}
