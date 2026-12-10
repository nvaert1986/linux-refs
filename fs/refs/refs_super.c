// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_super.c - the filesystem type "refs", mount options and the
 * superblock (spec 008 FR-001 to FR-003, T006).
 *
 * Without the writer's opt-in every mount is read-only (Principle I):
 * SB_RDONLY is forced, as for other read-only filesystems, because the
 * kernel cannot tell an explicit "rw" from a plain mount; a remount that
 * would clear it is refused with EROFS and a message naming the opt-in.
 * Nothing is written to the device then.
 *
 * The writer's opt-in (spec 034 FR-033, spec 038 FR-001, FR-002, release
 * 2.1): with "experimental_write" a mount is read-write unless "ro" is
 * given. A module built without CONFIG_REFS_FS_WRITE refuses it; with
 * the writer, nocsum and force_version are refused, the volume goes
 * through the mount gates (refs_wgate_mount()) and a refusal names its
 * reason; then the writer starts (refs_kwr.c). The remount rules are
 * spec 038's plan table (refs_reconfigure()).
 */
#include <linux/blkdev.h>
#include <linux/ctype.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/module.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/statfs.h>

#include "refs_fs.h"
#include "refs_kernel.h"
#include "refs_name.h"
#include "refs_upcase.h"
#include "refs_wgate.h"	/* REFS_WGATE_OPTION, also in the read-only build */
#ifdef REFS_FS_WRITE
#include "refs_kwr.h"
#endif

/* cache_mb= at most this many MiB (spec 012 T007) */
#define REFS_KPCACHE_MAX_MB	65536

enum {
	OPT_UID, OPT_GID, OPT_UMASK, OPT_FMASK, OPT_DMASK, OPT_FORCE_VERSION,
	OPT_DRIVELETTER, OPT_NOCSUM, OPT_STREAMS, OPT_STREAMDIR,
	OPT_CACHE_MB, OPT_WSL, OPT_EXP_WRITE, OPT_COMMIT,
};

/* commit= seconds (spec 038 FR-001, F-WR-040 rule 7): default and range */
#define REFS_COMMIT_DEFAULT	5
#define REFS_COMMIT_MIN		1
#define REFS_COMMIT_MAX		60

/* streams= (spec 009 clarification 4) */
static const struct constant_table refs_streams_modes[] = {
	{ "folder", REFS_MAP_FOLDER },
	{ "xattr", REFS_MAP_XATTR },
	{ "none", REFS_MAP_NONE },
	{}
};

static const struct fs_parameter_spec refs_param_spec[] = {
	fsparam_uid("uid", OPT_UID),
	fsparam_gid("gid", OPT_GID),
	fsparam_u32oct("umask", OPT_UMASK),
	fsparam_u32oct("fmask", OPT_FMASK),
	fsparam_u32oct("dmask", OPT_DMASK),
	fsparam_flag("force_version", OPT_FORCE_VERSION),
	fsparam_string("driveletter", OPT_DRIVELETTER),
	fsparam_flag("nocsum", OPT_NOCSUM),
	fsparam_enum("streams", OPT_STREAMS, refs_streams_modes),
	fsparam_string("streamdir", OPT_STREAMDIR),
	fsparam_u32("cache_mb", OPT_CACHE_MB),
	fsparam_flag("wsl", OPT_WSL),
	fsparam_flag("experimental_write", OPT_EXP_WRITE),
	fsparam_u32("commit", OPT_COMMIT),
	{}
};

static int refs_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct refs_mount_opts *o = fc->fs_private;
	struct fs_parse_result result;
	const char *s;
	int opt;

	opt = fs_parse(fc, refs_param_spec, param, &result);
	if (opt < 0)
		return opt;
	switch (opt) {
	case OPT_UID:
		o->uid = result.uid;
		break;
	case OPT_GID:
		o->gid = result.gid;
		break;
	case OPT_UMASK:
		o->fmask = result.uint_32 & 0777;
		o->dmask = result.uint_32 & 0777;
		break;
	case OPT_FMASK:
		o->fmask = result.uint_32 & 0777;
		break;
	case OPT_DMASK:
		o->dmask = result.uint_32 & 0777;
		break;
	case OPT_FORCE_VERSION:
		o->force_version = true;
		break;
	case OPT_DRIVELETTER:
		s = param->string;
		if (!s || !isalpha(s[0]) || (s[1] && (s[1] != ':' || s[2])))
			return invalfc(fc, "driveletter takes one letter");
		o->drive = toupper(s[0]);
		break;
	case OPT_NOCSUM:
		o->nocsum = true;
		break;
	case OPT_WSL:		/* spec 015 T004 */
		o->wsl = true;
		break;
	case OPT_EXP_WRITE:	/* spec 034 FR-033 */
		o->exp_write = true;
		break;
	case OPT_COMMIT:	/* spec 038 FR-001 */
		if (result.uint_32 < REFS_COMMIT_MIN ||
		    result.uint_32 > REFS_COMMIT_MAX)
			return invalfc(fc, "commit is %u to %u seconds",
				       REFS_COMMIT_MIN, REFS_COMMIT_MAX);
		o->commit_s = result.uint_32;
		break;
	case OPT_STREAMS:
		o->mode = result.uint_32;
		break;
	case OPT_CACHE_MB:	/* spec 012 T007 */
		if (result.uint_32 > REFS_KPCACHE_MAX_MB)
			return invalfc(fc, "cache_mb is at most %u",
				       REFS_KPCACHE_MAX_MB);
		o->cache_mb = result.uint_32;
		break;
	case OPT_STREAMDIR:
		s = param->string;
		if (!refs_map_name_ok(s, strlen(s)) || !strcmp(s, REFS_MAP_OWN))
			return invalfc(fc, "streamdir is not a usable name");
		kfree(o->sdir);
		o->sdir = kstrdup(s, GFP_KERNEL);
		if (!o->sdir)
			return -ENOMEM;
		break;
	}
	return 0;
}

static int refs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct refs_sb_info *sbi = REFS_SB(sb);

#ifdef REFS_FS_WRITE
	/* a commit reopens sbi->vol (a use-after-free here, soak run) */
	mutex_lock(&sbi->lock);
#endif
	buf->f_type = REFS_SUPER_MAGIC;
	buf->f_bsize = sbi->vol->vbr.cluster_size;
	buf->f_frsize = sbi->vol->vbr.cluster_size;
	buf->f_blocks = sbi->vol->vbr.clusters;
	buf->f_bfree = 0;		/* read-only: nothing to allocate */
	buf->f_bavail = 0;
	buf->f_fsid = u64_to_fsid(sbi->vol->vbr.serial);
#ifdef REFS_FS_WRITE
	/*
	 * as refs-fuse: the margin left out (spec 038 FR-015, 037 FR-015),
	 * and the reservations of dirty data (T018)
	 */
	if (sbi->kwr && !sbi->kwr->stopped) {
		buf->f_bfree = refs_kresv_free(refs_wsess_free_clusters(&sbi->kwr->w),
					       atomic64_read(&sbi->kwr->dirty),
					       sbi->vol->vbr.cluster_size);
		buf->f_bavail = buf->f_bfree;
	}
	mutex_unlock(&sbi->lock);
#endif
	/*
	 * In bytes of the display form: 255 units, up to 6 bytes each (an
	 * escaped surrogate), as vfat and exfat count (review finding 22)
	 */
	buf->f_namelen = 6 * REFS_NS_NAME_MAX;
	return 0;
}

static int refs_show_options(struct seq_file *m, struct dentry *root)
{
	struct refs_mount_opts *o = &REFS_SB(root->d_sb)->opts;

	seq_printf(m, ",uid=%u", from_kuid_munged(&init_user_ns, o->uid));
	seq_printf(m, ",gid=%u", from_kgid_munged(&init_user_ns, o->gid));
	seq_printf(m, ",fmask=%04o,dmask=%04o", o->fmask, o->dmask);
	if (o->force_version)
		seq_puts(m, ",force_version");
	if (o->drive)
		seq_printf(m, ",driveletter=%c", o->drive);
	if (o->nocsum)
		seq_puts(m, ",nocsum");
	if (o->wsl)
		seq_puts(m, ",wsl");
	if (o->mode != REFS_MAP_FOLDER)
		seq_printf(m, ",streams=%s",
			   o->mode == REFS_MAP_XATTR ? "xattr" : "none");
	if (o->sdir)
		seq_show_option(m, "streamdir", o->sdir);
	if (o->cache_mb != REFS_PCACHE_DEFAULT_MB)
		seq_printf(m, ",cache_mb=%u", o->cache_mb);
	if (o->exp_write)
		seq_printf(m, ",experimental_write,commit=%u", o->commit_s);
	return 0;
}

#ifdef REFS_FS_WRITE
/* sync(2), syncfs(2), unmount (FR-011): commit the open transaction */
static int refs_sync_fs(struct super_block *sb, int wait)
{
	return refs_kwr_sync(sb);
}

/* Unmount (FR-004): after the inodes are gone, the clean dismount */
static void refs_put_super(struct super_block *sb)
{
	refs_kwr_stop(sb);
}

/* fsfreeze (FR-005): the clean dismount; a new session when thawed */
static int refs_freeze_fs(struct super_block *sb)
{
	return refs_kwr_freeze(sb);
}

static int refs_unfreeze_fs(struct super_block *sb)
{
	return refs_kwr_unfreeze(sb);
}
#endif

static const struct super_operations refs_sops = {
	.alloc_inode = refs_alloc_inode,
	.free_inode = refs_free_inode,
	.evict_inode = refs_evict_inode,
	.statfs = refs_statfs,
	.show_options = refs_show_options,
#ifdef REFS_FS_WRITE
	.sync_fs = refs_sync_fs,
	.put_super = refs_put_super,
	.freeze_fs = refs_freeze_fs,
	.unfreeze_fs = refs_unfreeze_fs,
#endif
};

static void refs_free_sbi(struct refs_sb_info *sbi)
{
	if (!sbi)
		return;
#ifdef REFS_FS_WRITE
	refs_kwr_free(sbi);
	refs_wpend_free(&sbi->kept);
#endif
	refs_ns_close(sbi->ns);
	refs_volume_close(sbi->vol);
	refs_dev_put(sbi->dev);
	kvfree(sbi->upcase);
	refs_ino_map_free(sbi);
	kvfree(sbi->ra_buf);
	kfree(sbi->opts.sdir);
	kfree(sbi);
}

static int refs_sdir_check(struct super_block *sb,
			   const struct refs_entry *root);

/*
 * A read-write mount or remount (spec 038 FR-002, spec 034 FR-033 to
 * FR-036): refused without the writer, with nocsum or force_version, or
 * by the mount gates; each refusal is logged with its reason. Then the
 * writer starts on the volume and namespace of @sb.
 */
static int refs_write_start(struct super_block *sb, struct fs_context *fc)
{
#ifdef REFS_FS_WRITE
	struct refs_sb_info *sbi = REFS_SB(sb);
	unsigned int flags = REFS_WGATE_OPTIN;
	char *msg;
	int ret;

	if (sbi->opts.nocsum || sbi->opts.force_version) {
		errorfc(fc, "%pg: %s: not supported yet: %s with writing", sb->s_bdev,
			REFS_WGATE_OPTION, sbi->opts.nocsum ? "nocsum" : "force_version");
		return -EROFS;
	}
	msg = kzalloc(REFS_WGATE_MSG_LEN, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;
	if (bdev_read_only(sb->s_bdev))
		flags |= REFS_WGATE_RODEV;
	mutex_lock(&sbi->lock);
	ret = refs_wgate_mount(sbi->vol, flags, msg, REFS_WGATE_MSG_LEN);
	if (ret) {
		errorfc(fc, "%pg: %s", sb->s_bdev, msg[0] ? msg : "write gates failed");
		ret = -EROFS;
	} else {
		ret = refs_kwr_start(sb);
		if (ret) {
			errorfc(fc, "%pg: %s: not supported yet: %s (%d)", sb->s_bdev,
				REFS_WGATE_OPTION, ret == -EUCLEAN ?
				"a volume that was not shut down cleanly" :
				ret == -EOPNOTSUPP ? "writing this volume" :
				"the writer could not start", ret);
			ret = -EROFS;
		}
	}
	mutex_unlock(&sbi->lock);
	kfree(msg);
	return ret;
#else
	errorfc(fc, "%pg: experimental_write: built without write support (CONFIG_REFS_FS_WRITE)",
		sb->s_bdev);
	return -EROFS;
#endif
}

static int refs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct refs_mount_opts *o = fc->fs_private;
	struct refs_open_opts oo = { .force_version = o->force_version,
				     .nocsum = o->nocsum,
				     .pcache = &refs_kpcache_ops,
				     .pcache_bytes = (u64)o->cache_mb << 20 };
	static const u8 none[2];
	struct refs_sb_info *sbi;
	struct refs_entry root;
	struct inode *inode;
	int ret;

	sbi = kzalloc(sizeof(*sbi), GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;
	mutex_init(&sbi->lock);
	sbi->opts = *o;
	if (!sbi->opts.commit_s)
		sbi->opts.commit_s = REFS_COMMIT_DEFAULT;
	o->sdir = NULL;		/* now the superblock's */
	sbi->sdir = sbi->opts.sdir ? sbi->opts.sdir : REFS_MAP_STREAM_DIR;
	/* without it readahead goes page by page: slower, still correct */
	sbi->ra_buf = kvmalloc(REFS_RA_BUF, GFP_KERNEL);
	sb->s_fs_info = sbi;
	sb->s_flags |= SB_NOATIME;
	if (!o->exp_write)
		sb->s_flags |= SB_RDONLY;	/* refs_get_tree() made it so */
	/* no device node of a volume ever opens a host device (spec 018) */
	sb->s_iflags |= SB_I_NODEV;
	sb->s_magic = REFS_SUPER_MAGIC;
	sb->s_op = &refs_sops;
	set_default_d_op(sb, &refs_dentry_ops);
	sb->s_xattr = refs_xattr_handlers;
	sb->s_time_gran = 100;
	sb->s_maxbytes = MAX_LFS_FILESIZE;

	ret = refs_bdev_create(sb->s_bdev, &sbi->dev);
	if (!ret)
		ret = refs_volume_open(sbi->dev, &oo, &sbi->vol);
	if (ret) {
		/* not ReFS at all (-EINVAL): silent, as other probing filesystems */
		if (ret != -EINVAL && !(fc->sb_flags & SB_SILENT))
			errorfc(fc, "%pg: volume cannot be opened (%d)", sb->s_bdev,
				ret);
		return ret;
	}
#ifndef REFS_FS_WRITE
	if (o->exp_write)
		return refs_write_start(sb, fc);
#endif
	ret = refs_ns_open(sbi->vol, &sbi->ns);
	/*
	 * the dentry operations hash and compare names without the core lock
	 * (RCU path walk); a commit of the writer reopens the namespace and
	 * frees the old one (a use-after-free in refs_d_hash(), soak run), so
	 * they use a copy of the upcase table that lives as long as the
	 * mount (the writer never changes it)
	 */
	if (!ret) {
		sbi->upcase = kvmalloc_array(REFS_UPCASE_ENTRIES,
					     sizeof(*sbi->upcase), GFP_KERNEL);
		if (sbi->upcase)
			memcpy(sbi->upcase, sbi->ns->upcase,
			       REFS_UPCASE_ENTRIES * sizeof(*sbi->upcase));
		else
			ret = -ENOMEM;
	}
	if (!ret)
		ret = refs_ns_resolve(sbi->ns, none, 0, &root, NULL);
	if (ret) {
		errorfc(fc, "%pg: root directory cannot be read (%d)", sb->s_bdev,
			ret);
		return ret;
	}
	inode = refs_iget(sb, &root, 0);
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	sb->s_root = d_make_root(inode);
	if (!sb->s_root)
		return -ENOMEM;
	if (o->force_version)
		pr_warn("refs: %pg: mounted with force_version\n", sb->s_bdev);
	if (sbi->opts.nocsum)
		pr_warn("refs: %pg: mounted with nocsum: data checksums are not verified\n",
			sb->s_bdev);
	ret = refs_sdir_check(sb, &root);
	if (!ret && !sb_rdonly(sb))
		ret = refs_write_start(sb, fc);
	return ret;
}

/* Show the stream folder unless a real top-level entry has its name */
static int refs_sdir_check(struct super_block *sb, const struct refs_entry *root)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_entry e;
	size_t units;
	u8 *n16;
	int ret;

	if (sbi->opts.mode != REFS_MAP_FOLDER)
		return 0;
	n16 = kmalloc(4 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!n16)
		return -ENOMEM;
	ret = refs_display_to_utf16(sbi->sdir, strlen(sbi->sdir), n16,
				    REFS_NS_NAME_MAX, &units);
	if (!ret)
		ret = refs_ns_lookup(sbi->ns, root->dir_id, n16, units, &e,
				     n16 + 2 * REFS_NS_NAME_MAX);
	kfree(n16);
	sbi->sdir_shown = ret == -ENOENT;
	if (!sbi->sdir_shown)
		pr_warn("refs: %pg: the volume has its own \"%s\": the stream folder is not shown (streamdir= names another)\n",
			sb->s_bdev, sbi->sdir);
	return 0;
}

static int refs_get_tree(struct fs_context *fc)
{
	struct refs_mount_opts *o = fc->fs_private;

	/* without the opt-in the device is opened read-only (FR-001) */
	if (!o->exp_write)
		fc->sb_flags |= SB_RDONLY;
	return get_tree_bdev(fc, refs_fill_super);
}

/*
 * Remount (spec 038 plan, remount rules): options were checked by
 * refs_parse_param(); only experimental_write and commit= are applied.
 *   ro -> rw: refused with EROFS unless the mount or the remount has
 *     experimental_write; then FR-002's checks and the writer start;
 *   rw -> ro: write back, commit, the clean dismount (FR-004);
 *   rw -> rw: commit= may change;
 *   any -> rw with nocsum or force_version: refused with EROFS.
 */
static int refs_reconfigure(struct fs_context *fc)
{
	struct super_block *sb = fc->root->d_sb;
	struct refs_mount_opts *o = fc->fs_private;
	struct refs_sb_info *sbi = REFS_SB(sb);
	bool is_rw = !sb_rdonly(sb), want_rw = is_rw;
	int ret;

	if (fc->sb_flags_mask & SB_RDONLY)
		want_rw = !(fc->sb_flags & SB_RDONLY);
	/* the plan's remount table: nocsum or force_version with rw */
	if (want_rw && (o->nocsum || o->force_version)) {
		errorfc(fc, "%pg: %s: not supported yet: %s with writing", sb->s_bdev,
			REFS_WGATE_OPTION, o->nocsum ? "nocsum" : "force_version");
		return -EROFS;
	}
	if (want_rw && !is_rw) {
		if (!o->exp_write && !sbi->opts.exp_write) {
			errorfc(fc, "read-write needs -o rw,experimental_write");
			return -EROFS;
		}
#ifdef REFS_FS_WRITE
		refs_kwr_free(sbi);
		/* the gates read the last writer's clean dismount */
		mutex_lock(&sbi->lock);
		ret = refs_kwr_reload(sb);
		mutex_unlock(&sbi->lock);
		if (ret) {
			errorfc(fc, "%pg: the volume cannot be opened again (%d)",
				sb->s_bdev, ret);
			return -EROFS;
		}
#endif
		sbi->opts.exp_write = true;
		if (o->commit_s)
			sbi->opts.commit_s = o->commit_s;
		ret = refs_write_start(sb, fc);
		if (ret)
			return ret;
	} else if (!want_rw && is_rw) {
		ret = sync_filesystem(sb);
#ifdef REFS_FS_WRITE
		if (!ret)
			ret = refs_kwr_stop(sb);
#endif
		if (ret)
			return ret;
	} else if (want_rw && o->commit_s) {
		sbi->opts.commit_s = o->commit_s;
#ifdef REFS_FS_WRITE
		mutex_lock(&sbi->lock);
		if (sbi->kwr)
			sbi->kwr->w.commit_s = o->commit_s;
		mutex_unlock(&sbi->lock);
#endif
	}
	return 0;
}

static void refs_free_fc(struct fs_context *fc)
{
	struct refs_mount_opts *o = fc->fs_private;

	if (o)
		kfree(o->sdir);
	kfree(o);
}

static const struct fs_context_operations refs_context_ops = {
	.parse_param = refs_parse_param,
	.get_tree = refs_get_tree,
	.reconfigure = refs_reconfigure,
	.free = refs_free_fc,
};

/*
 * A remount gets option storage too: the VFS passes its options to
 * refs_parse_param() (libmount repeats the fstab options on a remount),
 * which writes into it. They are checked there and not applied: a mount
 * keeps the options it was mounted with (refs_reconfigure()).
 */
static int refs_init_fs_context(struct fs_context *fc)
{
	struct refs_mount_opts *o;

	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return -ENOMEM;
	o->uid = current_uid();
	o->gid = current_gid();
	o->fmask = 0022;
	o->dmask = 0022;
	o->cache_mb = REFS_PCACHE_DEFAULT_MB;
	fc->fs_private = o;
	fc->ops = &refs_context_ops;
	return 0;
}

static void refs_kill_sb(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);

	kill_block_super(sb);
	refs_free_sbi(sbi);
}

struct file_system_type refs_fs_type = {
	.owner = THIS_MODULE,
	.name = "refs",
	.init_fs_context = refs_init_fs_context,
	.parameters = refs_param_spec,
	.kill_sb = refs_kill_sb,
	.fs_flags = FS_REQUIRES_DEV,
};
MODULE_ALIAS_FS("refs");
