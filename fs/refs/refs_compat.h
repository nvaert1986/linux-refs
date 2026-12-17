/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_compat.h - differences between the supported kernels (spec 008
 * T009: 6.18 and later). Each difference is detected by Kbuild from the
 * kernel's own headers, not from the version number, so distribution
 * kernels with backports take the right branch.
 */
#ifndef REFS_COMPAT_H
#define REFS_COMPAT_H

#include <linux/fs.h>
#ifdef REFS_HAVE_FSERROR
#include <linux/fserror.h>
#else
#include <linux/fsnotify.h>
#endif

/*
 * From 7.4 every struct mnt_idmap pointer handed to a file system is const
 * (->getattr() and the other inode operations, see the kernel's
 * Documentation/filesystems/porting.rst). Kbuild defines
 * REFS_HAVE_CONST_IDMAP when <linux/mnt_idmapping.h> declares nop_mnt_idmap
 * const.
 */
#ifdef REFS_HAVE_CONST_IDMAP
#define REFS_IDMAP_CONST const
#else
#define REFS_IDMAP_CONST
#endif

/*
 * The inode state: a plain field up to 6.18.63, read through
 * inode_state_read_once() from 6.18.64 and 7.0 (Kbuild defines
 * REFS_HAVE_INODE_STATE_READ when <linux/fs.h> has it)
 */
static inline bool refs_inode_is_new(struct inode *inode)
{
#ifdef REFS_HAVE_INODE_STATE_READ
	return inode_state_read_once(inode) & I_NEW;
#else
	return READ_ONCE(inode->i_state) & I_NEW;
#endif
}

/*
 * A file system error for fanotify's FAN_FS_ERROR (spec 093): @err is a
 * positive errno, EUCLEAN for damaged metadata, EIO for a read error or
 * a data checksum mismatch (@write: a write error of the writer). Up to
 * 6.18 fsnotify_sb_error() reports it at once; from 7.0 fserror_report()
 * (<linux/fserror.h>, REFS_HAVE_FSERROR) queues it to a worker, which
 * needs an allocation: GFP_NOFS, as callers may hold the core lock.
 */
static inline void refs_fs_error(struct super_block *sb, struct inode *inode,
				 int err, bool write)
{
#ifdef REFS_HAVE_FSERROR
	fserror_report(sb, inode, err == EUCLEAN ? FSERR_METADATA :
		       write ? FSERR_BUFFERED_WRITE : FSERR_BUFFERED_READ,
		       0, 0, -err, GFP_NOFS);
#else
	fsnotify_sb_error(sb, inode, err);
#endif
}

#endif /* REFS_COMPAT_H */
