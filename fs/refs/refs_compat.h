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

#endif /* REFS_COMPAT_H */
