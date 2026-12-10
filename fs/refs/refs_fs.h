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

#include "refs_map.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_volume.h"
#include "refs_wpend.h"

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
 * @exp_write: experimental_write, the writer's opt-in (spec 034 FR-033)
 * @commit_s: commit= seconds of a read-write mount (spec 038 FR-001)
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
	bool exp_write;
	unsigned int commit_s;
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
 * @ino_over: @ino_map has entries for file IDs refs_ino_of() would
 *	compute a number for (a 3.4 move kept the inode's number, spec 038);
 *	while false computed numbers skip the table
 * @kwr: the writer of a read-write mount (spec 038), or NULL
 * @kept: the pending deletes and open periods (F-USN-010) between two
 *	writers: a freeze or a remount to read-only ends the writer while
 *	files stay open; the next writer takes them over (refs_kwr_start())
 * @kreload: a writer committed and ended (its clean dismount is newer
 *	than @vol): the volume opens again before the next writer
 *	(refs_kwr_reload())
 * @vgen: counts the volume reopens of the writer's commits: streams and
 *	listings opened before one are opened again (spec 038)
 */
struct refs_kwr;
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
	bool ino_over;
	struct refs_kwr *kwr;
	struct refs_wpend kept;
	bool kreload;
	u64 vgen;
	u16 *upcase;	/* the volume's upcase table, for the dcache (below) */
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
 * @wpdir: the directory the writer addresses a REFS_K_REAL inode in (its
 *	parent as the last lookup found it; 0: @e.dir_id), spec 038
 * @wnew: refs_sb_info.vgen + 1 when the inode was made in the open
 *	transaction (create, mkdir): nothing of it is stored yet
 * @wtx: refs_sb_info.vgen + 1 when the inode (a file's record or data, a
 *	directory's names) was changed in the open transaction: reads of its
 *	streams and listings commit first (refs_kns_changed(), spec 038)
 * @sgen: refs_sb_info.vgen when @stream was opened
 * @mgen: refs_sb_info.vgen when @mirror was built
 * @nopen: open files of a REFS_K_REAL file (spec 038 T010)
 * @pending: its last name was unlinked while open: the name is hidden and
 *	deleted when the inode is evicted (FR-017, 034 FR-027)
 * @intg: its data stream carried data checksums at the last open (spec
 *	038 T017: writes check the units they carry over first)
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
	u64 wpdir;
	u64 wnew;
	u64 wtx;
	u64 sgen;
	u64 mgen;
	atomic_t nopen;
	bool pending;
	bool intg;
	struct inode vfs_inode;
};

static inline struct refs_inode_info *REFS_I(struct inode *inode)
{
	return container_of(inode, struct refs_inode_info, vfs_inode);
}

extern struct file_system_type refs_fs_type;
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
int refs_getattr(struct mnt_idmap *idmap, const struct path *path,
		 struct kstat *stat, u32 request_mask, unsigned int flags);

/* refs_file.c */
void refs_file_evict(struct inode *inode);
int refs_link_target(struct inode *inode, u32 depth, char **out);
u32 refs_dentry_depth(struct dentry *dentry);
#ifdef REFS_FS_WRITE
/* refs_kns.c (spec 038 T008) */
void refs_kns_settle(struct inode *inode);
bool refs_kns_changed(struct inode *inode);
int refs_kns_lookup(struct inode *dir, const u8 *n16, u16 units,
		    struct refs_entry *e, u8 *stored, bool *changed);
void refs_kns_mark(struct inode *inode);
void refs_kns_set_entry(struct inode *inode, const struct refs_entry *e);
void refs_ino_rekey(struct inode *inode, const struct refs_entry *e);
void refs_kns_refresh(struct inode *inode);
int refs_kns_create(struct mnt_idmap *idmap, struct inode *dir,
		    struct dentry *dentry, umode_t mode, bool excl);
struct dentry *refs_kns_mkdir(struct mnt_idmap *idmap, struct inode *dir,
			      struct dentry *dentry, umode_t mode);
int refs_kns_unlink(struct inode *dir, struct dentry *dentry);
void refs_kns_evict(struct inode *inode);
int refs_kns_open(struct inode *inode, struct file *file);
void refs_kns_release(struct inode *inode, struct file *file);
int refs_kns_create_open(struct inode *dir, struct dentry *dentry,
			 struct file *file);
int refs_kns_unote(struct file *file, u32 reason);
int refs_kns_wnote(struct file *file, loff_t pos, size_t len);
void refs_kns_prepare_read(struct inode *inode);
long refs_kns_fallocate(struct file *file, int mode, loff_t off, loff_t len);
int refs_kns_stream_set(struct inode *inode, const char *sname,
			const void *value, size_t size, int flags);
int refs_kns_attrib_set(struct inode *inode, int a, const void *value,
			size_t size);
bool refs_kns_hidden(struct refs_sb_info *sbi, u64 dir_id, const u8 *name,
		     u16 units);
int refs_kns_rmdir(struct inode *dir, struct dentry *dentry);
int refs_kns_rename(struct mnt_idmap *idmap, struct inode *odir,
		    struct dentry *odentry, struct inode *ndir,
		    struct dentry *ndentry, unsigned int flags);
int refs_kns_link(struct dentry *old, struct inode *dir, struct dentry *dentry);
int refs_kns_space(struct super_block *sb, u64 bytes);
int refs_kns_write(struct inode *inode, loff_t pos, const void *data, u32 len);
int refs_kns_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		     struct iattr *attr);
bool refs_kns_ro(struct inode *inode);
int refs_kns_permission(struct mnt_idmap *idmap, struct inode *inode,
			int mask);
#endif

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
 * @dir_id: the directory listed (pending deletes are skipped, spec 038)
 * @ref: references (open files and a mirror inode); not changed once
 *	built
 */
struct refs_dirlist {
	struct refs_dirent **d;
	size_t n, max;
	char *buf;
	struct refs_sb_info *sbi;
	u64 dir_id;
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

#endif /* REFS_FS_H */
