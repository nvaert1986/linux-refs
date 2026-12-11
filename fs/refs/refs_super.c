// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_super.c - the filesystem type "refs", mount options and the
 * superblock (spec 008 FR-001 to FR-003, T006).
 *
 * Every mount is read-only (Principle I): SB_RDONLY is forced, as for
 * other read-only filesystems, because the kernel cannot tell an explicit
 * "rw" from a plain mount; a remount that would clear it is refused with
 * EROFS. Nothing is ever written to the device.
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
#include "refs_volinfo.h"
#include "refs_kernel.h"
#include "refs_name.h"

/* cache_mb= at most this many MiB (spec 012 T007) */
#define REFS_KPCACHE_MAX_MB	65536

enum {
	OPT_UID, OPT_GID, OPT_UMASK, OPT_FMASK, OPT_DMASK, OPT_FORCE_VERSION,
	OPT_DRIVELETTER, OPT_NOCSUM, OPT_STREAMS, OPT_STREAMDIR,
	OPT_CACHE_MB, OPT_WSL, OPT_CHECKPOINT,
};

/* streams= (spec 009 clarification 4) */
static const struct constant_table refs_streams_modes[] = {
	{ "folder", REFS_MAP_FOLDER },
	{ "xattr", REFS_MAP_XATTR },
	{ "none", REFS_MAP_NONE },
	{}
};

/* checkpoint= (spec 091): the newest (default) or the older copy */
static const struct constant_table refs_ckpt_modes[] = {
	{ "newest", 0 },
	{ "older", 1 },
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
	fsparam_enum("checkpoint", OPT_CHECKPOINT, refs_ckpt_modes),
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
	case OPT_STREAMS:
		o->mode = result.uint_32;
		break;
	case OPT_CHECKPOINT:	/* spec 091 */
		o->older_ckpt = result.uint_32;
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

	buf->f_type = REFS_SUPER_MAGIC;
	buf->f_bsize = sbi->vol->vbr.cluster_size;
	buf->f_frsize = sbi->vol->vbr.cluster_size;
	buf->f_blocks = sbi->vol->vbr.clusters;
	buf->f_bfree = 0;		/* read-only: nothing to allocate */
	buf->f_bavail = 0;
	/*
	 * In bytes of the display form: 255 units, up to 6 bytes each (an
	 * escaped surrogate), as vfat and exfat count (review finding 22)
	 */
	buf->f_namelen = 6 * REFS_NS_NAME_MAX;
	buf->f_fsid = u64_to_fsid(sbi->vol->vbr.serial);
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
	if (o->older_ckpt)
		seq_puts(m, ",checkpoint=older");
	if (o->mode != REFS_MAP_FOLDER)
		seq_printf(m, ",streams=%s",
			   o->mode == REFS_MAP_XATTR ? "xattr" : "none");
	if (o->sdir)
		seq_show_option(m, "streamdir", o->sdir);
	if (o->cache_mb != REFS_PCACHE_DEFAULT_MB)
		seq_printf(m, ",cache_mb=%u", o->cache_mb);
	return 0;
}

static const struct super_operations refs_sops = {
	.alloc_inode = refs_alloc_inode,
	.free_inode = refs_free_inode,
	.evict_inode = refs_evict_inode,
	.statfs = refs_statfs,
	.show_options = refs_show_options,
};

static void refs_free_sbi(struct refs_sb_info *sbi)
{
	if (!sbi)
		return;
	refs_ns_close(sbi->ns);
	refs_volume_close(sbi->vol);
	refs_dev_put(sbi->dev);
	refs_ino_map_free(sbi);
	kvfree(sbi->ra_buf);
	kfree(sbi->opts.sdir);
	kfree(sbi);
}

static int refs_sdir_check(struct super_block *sb,
			   const struct refs_entry *root);

/*
 * Spec 095: the volume label for FS_IOC_GETFSLABEL (3.4, 3.7, 3.14; ""
 * elsewhere or when it cannot be read, logged by the core) and the UUID
 * for FS_IOC_GETFSUUID: the volume serial number (F-VBR-015), 8 bytes
 */
static void refs_mount_volinfo(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	u8 l16[2 * REFS_LABEL_MAX_UNITS], serial[8];
	u32 units = 0;
	int i;

	sbi->label[0] = 0;
	mutex_lock(&sbi->lock);
	if (!refs_volume_label(sbi->vol, l16, &units))
		refs_utf16_to_display(l16, units, sbi->label,
				      sizeof(sbi->label));
	mutex_unlock(&sbi->lock);
	for (i = 0; i < 8; i++)
		serial[i] = sbi->vol->vbr.serial >> (8 * i);
	super_set_uuid(sb, serial, sizeof(serial));
}

static int refs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct refs_mount_opts *o = fc->fs_private;
	struct refs_open_opts oo = { .force_version = o->force_version,
				     .nocsum = o->nocsum,
				     .older_ckpt = o->older_ckpt,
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
	o->sdir = NULL;		/* now the superblock's */
	sbi->sdir = sbi->opts.sdir ? sbi->opts.sdir : REFS_MAP_STREAM_DIR;
	/* without it readahead goes page by page: slower, still correct */
	sbi->ra_buf = kvmalloc(REFS_RA_BUF, GFP_KERNEL);
	sb->s_fs_info = sbi;
	sb->s_flags |= SB_RDONLY | SB_NOATIME;
	/* no device node of a volume ever opens a host device (spec 018) */
	sb->s_iflags |= SB_I_NODEV;
	sb->s_magic = REFS_SUPER_MAGIC;
	sb->s_op = &refs_sops;
	set_default_d_op(sb, &refs_dentry_ops);
	sb->s_xattr = refs_xattr_handlers;
	sb->s_export_op = &refs_export_ops;	/* spec 094 */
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
	ret = refs_ns_open(sbi->vol, &sbi->ns);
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
	refs_mount_volinfo(sb);
	/* spec 091: the copy and both clocks, as refs-info names them */
	if (o->older_ckpt)
		pr_info("refs: %pg: mounted as of the older checkpoint (copy %d, clock %llu; newest clock %llu)\n",
			sb->s_bdev, sbi->vol->ck.copy,
			(unsigned long long)sbi->vol->ck.clock,
			(unsigned long long)sbi->vol->ck.other_clock);
	return refs_sdir_check(sb, &root);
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
	return get_tree_bdev(fc, refs_fill_super);
}

/*
 * A remount may keep or set read-only, never clear it (Principle I); its
 * options were checked by refs_parse_param() and are not applied
 */
static int refs_reconfigure(struct fs_context *fc)
{
	if (!(fc->sb_flags & SB_RDONLY))
		return -EROFS;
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
	if (fc->purpose != FS_CONTEXT_FOR_RECONFIGURE)
		fc->sb_flags |= SB_RDONLY;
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
	/* idmapped mounts (spec 092): getattr and permission take the idmap */
	.fs_flags = FS_REQUIRES_DEV | FS_ALLOW_IDMAP,
};
MODULE_ALIAS_FS("refs");
