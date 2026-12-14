/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_fs.h - the VFS layer of the kernel driver (spec 008): the
 * per-superblock state shared by refs_super.c and the inode, directory
 * and file code.
 */
#ifndef REFS_FS_H
#define REFS_FS_H

#include <linux/fs.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/rbtree.h>
#include <linux/uidgid.h>

#include "refs_compat.h"
#include "refs_map.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_volume.h"

#define REFS_SUPER_MAGIC	0x52654653	/* "ReFS" */
#define REFS_RA_BUF		(256 * 1024)	/* readahead chunk (refs_file.c) */

/**
 * struct refs_mount_opts - what the mount options set (spec 008 FR-002)
 * @uid: owner of every file
 * @gid: group of every file
 * @fmask: permission mask of files
 * @dmask: permission mask of directories
 * @force_version: accept a 3.x version outside 3.1 to 3.14 (logged)
 * @drive: the volume's drive letter in Windows ('A' to 'Z'), or 0
 * @nocsum: data checksums are not verified (spec 009 FR-020)
 * @mode: streams= (spec 009 clarification 4)
 * @sdir: streamdir=, or NULL for the default name (kmalloc'd)
 * @cache_mb: cache_mb=, the verified-page cache in MiB (spec 012 T007)
 * @wsl: wsl, owner, group and permission bits from WSL's EAs (spec 015)
 * @older_ckpt: checkpoint=older, the older checkpoint copy (spec 091)
 */
struct refs_mount_opts {
	kuid_t uid;
	kgid_t gid;
	umode_t fmask;
	umode_t dmask;
	bool force_version;
	u16 drive;
	bool nocsum;
	enum refs_map_mode mode;
	char *sdir;
	unsigned int cache_mb;
	bool wsl;
	bool older_ckpt;
};

/**
 * struct refs_sb_info - a mounted volume
 * @lock: held around every call into the core (spec 008 FR-032)
 * @dev: the core's device on the block device
 * @vol: the open volume
 * @ns: its namespace
 * @opts: the mount options
 * @ra_buf: REFS_RA_BUF bytes for readahead (under @lock), or NULL
 * @sdir: the stream folder's name
 * @sdir_shown: folder mode and no real top-level entry of that name
 * @ino_map: inode numbers of file IDs that do not fit refs_ino_of()'s
 *	scheme, per mount (under @lock; spec 010 FR-021)
 * @ino_next: the counter behind them
 * @label: the volume label in display form, "" if none (spec 095)
 */
struct refs_sb_info {
	struct mutex lock;	/* around every core call */
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct refs_mount_opts opts;
	u8 *ra_buf;
	const char *sdir;
	bool sdir_shown;
	struct rb_root ino_map;
	u64 ino_next;
	char label[4 * 32 + 1];
};

/*
 * Inode kinds: the volume's own entries, and the stream folder of spec 009
 * (clarifications 1, 2, 5): the mirror of a directory, the folder of one
 * entry's streams (a file's folder, or a directory's ":" folder), a
 * stream file; and for files with stream snapshots (spec 014) the
 * ":snapshots" folder in the stream folder and one file per snapshot.
 * Virtual inodes keep the owner's entry. The values are part of the inode
 * numbers (refs_virt_ino()) and never change.
 */
enum refs_kind {
	REFS_K_REAL,
	REFS_K_MIRROR,
	REFS_K_SLIST,
	REFS_K_SFILE,
	REFS_K_SNAPLIST,
	REFS_K_SNAPFILE,
};

static inline struct refs_sb_info *REFS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

/**
 * struct refs_inode_info - a file, directory or link of the volume
 * @e: its entry (the stored name copied into @name16): what the core
 *	needs to read its record, data and reparse point
 * @id: its identity (of the owner for a virtual inode), refs_entry_id():
 *	the inode cache's key with @kind, @sname and @slen
 * @name16: the stored name
 * @case_sensitive: a directory whose names are case-sensitive (F-NS-024)
 * @stream: a file's data stream, opened on first use (refs_file.c)
 * @kind: enum refs_kind
 * @sname: REFS_K_SFILE, REFS_K_SNAPFILE: the stream or snapshot name as
 *	stored (kmalloc'd)
 * @slen: its length in code units
 * @mirror: a directory's or a REFS_K_MIRROR's listing, built on the first
 *	open and shared by later ones (the volume does not change while
 *	mounted; spec 012 T008, review finding 4); freed with the inode. Set
 *	under the volume lock.
 * @cz_known: @cz is known (a marker walk ran, spec 090 FR-005)
 * @cz: the file has data in a compressed container
 * @pdir: a file's directory where a name of it was looked up, 0 before
 *	any (spec 094: the NFS file handle names it)
 * @vfs_inode: the VFS inode
 */
struct refs_inode_info {
	struct refs_entry e;
	struct refs_file_id id;
	u8 name16[2 * REFS_NS_NAME_MAX];
	bool case_sensitive;
	struct refs_stream *stream;
	u8 kind;
	u8 *sname;
	u16 slen;
	struct refs_dirlist *mirror;
	bool cz_known;
	bool cz;
	u64 pdir;
	struct inode vfs_inode;
};

static inline struct refs_inode_info *REFS_I(struct inode *inode)
{
	return container_of(inode, struct refs_inode_info, vfs_inode);
}

extern struct file_system_type refs_fs_type;
extern const struct export_operations refs_export_ops;
int refs_dir_depth(struct refs_sb_info *sbi, u64 dir, u32 *depth);
extern const struct dentry_operations refs_dentry_ops;
bool refs_display_eq(const u16 *upcase, bool ci, const char *a, size_t alen,
		     const char *b, size_t blen);
extern const struct inode_operations refs_dir_iops;
extern const struct file_operations refs_dir_fops;
extern const struct address_space_operations refs_aops;
extern const struct inode_operations refs_file_iops;
extern const struct file_operations refs_file_fops;
extern const struct inode_operations refs_symlink_iops;
extern const struct inode_operations refs_sdir_iops;
extern const struct file_operations refs_sdir_fops;
extern const struct xattr_handler * const refs_xattr_handlers[];

/* refs_inode.c */
int refs_inode_cache_init(void);
void refs_inode_cache_destroy(void);
struct inode *refs_alloc_inode(struct super_block *sb);
void refs_free_inode(struct inode *inode);
void refs_evict_inode(struct inode *inode);
u64 refs_ino_of(struct refs_sb_info *sbi, const struct refs_entry *e);
void refs_ino_map_free(struct refs_sb_info *sbi);
bool refs_entry_is_link(const struct refs_entry *e);
struct inode *refs_iget(struct super_block *sb, const struct refs_entry *e,
			u32 depth);
struct inode *refs_iget_virt(struct super_block *sb, u8 kind,
			     const struct refs_entry *owner, const u8 *sname,
			     u16 slen, u64 ssize);
u64 refs_virt_ino(u8 kind, const struct refs_entry *owner, const u8 *sname,
		  u16 slen);
void refs_ft_ts(u64 ft, struct timespec64 *ts);
void refs_report_err(struct inode *inode, int ret);
int refs_getattr(REFS_IDMAP_CONST struct mnt_idmap *idmap,
		 const struct path *path, struct kstat *stat,
		 u32 request_mask, unsigned int flags);

/* refs_file.c */
void refs_file_evict(struct inode *inode);
int refs_link_target(struct inode *inode, u32 depth, char **out);
u32 refs_dentry_depth(struct dentry *dentry);

/* refs_dir.c: listings, shared with refs_sdir.c */
#define NAME_BYTES	(3 * 2 * REFS_NS_NAME_MAX + 8)

struct refs_dirent;

/**
 * struct refs_dirlist - a directory listing, read at open
 * @d: the names
 * @n: their number
 * @max: room in @d
 * @buf: NAME_BYTES bytes for building a name
 * @sbi: the volume (for inode numbers)
 * @ref: references (open files and a mirror inode); not changed once
 *	built
 */
struct refs_dirlist {
	struct refs_dirent **d;
	size_t n, max;
	char *buf;
	struct refs_sb_info *sbi;
	refcount_t ref;
};

size_t refs_entry_name(const struct refs_entry *e, char *buf);
struct refs_dirlist *refs_dirlist_new(void);
int refs_dirlist_add(struct refs_dirlist *l, const char *name, size_t len,
		     u64 ino, u8 type);
void refs_dirlist_free(struct refs_dirlist *l);
struct refs_dirlist *refs_dirlist_get(struct refs_dirlist *l);
int refs_iterate(struct file *file, struct dir_context *ctx);
int refs_dir_release(struct inode *inode, struct file *file);

/* refs_sdir.c (callers hold the volume lock) */
bool refs_has_streams(struct refs_sb_info *sbi, const struct refs_entry *e);
int refs_find_stream(struct refs_sb_info *sbi, const struct refs_entry *e,
		     const char *name, size_t len, u8 *name16, u16 *units,
		     u64 *size);

/* refs_xattr.c */
ssize_t refs_listxattr(struct dentry *dentry, char *buf, size_t size);
struct file_kattr;
int refs_file_markers(struct inode *inode, struct refs_markers *m,
		      bool shared);
int refs_fileattr_get(struct dentry *dentry, struct file_kattr *fa);
long refs_ioctl(struct file *file, unsigned int cmd, unsigned long arg);

#endif /* REFS_FS_H */
