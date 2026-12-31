// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_super.c - the filesystem type "refs", mount options and the
 * superblock (spec 008 FR-001 to FR-003, T006).
 *
 * Read-only is the default (Principle I): a mount writes only when it
 * asked for writing (spec 042 FR-002), by the VFS "rw" flag of the new
 * mount API (fsconfig(FSCONFIG_SET_FLAG, "rw"), which util-linux 2.39 and
 * later send for -o rw), by "rw" in the mount(2) data (the VFS parses it
 * into the same flag) or by the 2.1 opt-in "experimental_write", an alias
 * of rw since 2.2 (FR-008, one notice per mount). "ro" in any form wins.
 * Every other mount gets SB_RDONLY forced and the device opened read-only,
 * and nothing is written to it.
 *
 * A request for writing (spec 034 FR-033, spec 038 FR-001, FR-002): a
 * module built without CONFIG_REFS_FS_WRITE refuses it; with the writer,
 * nocsum, force_version and checkpoint=older are refused, the volume goes
 * through the mount gates (refs_wgate_mount()) and a refusal names its
 * reason (EROFS, never a silent read-only mount, FR-004); then the writer
 * starts (refs_kwr.c). The remount rules are spec 038's plan table with
 * spec 042 FR-013 (refs_reconfigure()).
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
#include "refs_volinfo.h"
#include "refs_wgate.h"	/* refs_wgate_asked(), also in the read-only build */
#ifdef REFS_FS_WRITE
#include "refs_kwr.h"
#include "refs_wver.h"
#endif

/* cache_mb= at most this many MiB (spec 012 T007) */
#define REFS_KPCACHE_MAX_MB	65536

enum {
	OPT_UID, OPT_GID, OPT_UMASK, OPT_FMASK, OPT_DMASK, OPT_FORCE_VERSION,
	OPT_DRIVELETTER, OPT_NOCSUM, OPT_STREAMS, OPT_STREAMDIR,
	OPT_CACHE_MB, OPT_WSL, OPT_EXP_WRITE, OPT_COMMIT, OPT_CHECKPOINT,
	OPT_REPLAY, OPT_UNVERIFIED, OPT_COPY,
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
	fsparam_flag("experimental_write", OPT_EXP_WRITE),
	fsparam_u32("commit", OPT_COMMIT),
	fsparam_enum("checkpoint", OPT_CHECKPOINT, refs_ckpt_modes),
	fsparam_flag("replay", OPT_REPLAY),
	fsparam_string("unverified", OPT_UNVERIFIED),
	fsparam_string("copy", OPT_COPY),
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
	case OPT_EXP_WRITE:	/* spec 034 FR-033; an alias of rw, spec 042 */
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
	case OPT_CHECKPOINT:	/* spec 091 */
		o->older_ckpt = result.uint_32;
		break;
	case OPT_REPLAY:	/* spec 041 FR-004 */
		o->replay = true;
		break;
	case OPT_UNVERIFIED:	/* spec 041 FR-007 */
		if (strcmp(param->string, "replay"))
			return invalfc(fc, "unverified takes \"replay\"");
		o->unverified_replay = true;
		break;
	case OPT_COPY:		/* spec 056 FR-025: in copy order */
		if (o->ncopy >= REFS_COPIES_MAX)
			return invalfc(fc, "copy=: at most %u views, a mirror has 2 or 3 copies",
				       REFS_COPIES_MAX);
		o->copy[o->ncopy] = kstrdup(param->string, GFP_KERNEL);
		if (!o->copy[o->ncopy])
			return -ENOMEM;
		o->ncopy++;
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
		u32 cs = sbi->vol->vbr.cluster_size;

		buf->f_bfree = refs_kresv_free(refs_wsess_free_clusters(&sbi->kwr->w),
					       refs_kns_waiting(sbi) * cs, cs);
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
	unsigned int i;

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
	/*
	 * spec 042 FR-016: rw or ro comes from the VFS; commit= on writing
	 * mounts only and never the alias, so the options shown can be given
	 * to a remount unchanged
	 */
	if (!sb_rdonly(root->d_sb))
		seq_printf(m, ",commit=%u", o->commit_s);
	if (o->replay)
		seq_puts(m, ",replay");
	if (o->unverified_replay)
		seq_puts(m, ",unverified=replay");
	for (i = 0; i < o->ncopy; i++)
		seq_show_option(m, "copy", o->copy[i]);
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

static void refs_copies_lock(void *ctx)
{
	mutex_lock(ctx);
}

static void refs_copies_unlock(void *ctx)
{
	mutex_unlock(ctx);
}

/* the unmount line of FR-029, then the views released */
static void refs_copies_close(struct refs_sb_info *sbi)
{
	u32 i;

	refs_copy_summary(&sbi->copies);
	for (i = 0; i < sbi->copies.n; i++)
		refs_dev_put(sbi->copies.dev[i]);
	sbi->copies.n = 0;
}

/*
 * copy= (spec 056 FR-025, FR-027): every view opened read-only; the
 * mounted device itself, a view named twice, a writable view and another
 * logical block size refused here, the count, sizes, VBR and nocsum by
 * the core at volume open
 */
static int refs_copies_open(struct super_block *sb, struct fs_context *fc)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_mount_opts *o = &sbi->opts;
	u32 i, j;
	int ret;

	if (!o->ncopy)
		return 0;
	if (o->ncopy < REFS_COPIES_MIN)
		return invalfc(fc, "copy=: %u view given, a mirror has 2 or 3 copies",
			       o->ncopy);
	mutex_init(&sbi->copies_lock);
	sbi->copies.lock = refs_copies_lock;
	sbi->copies.unlock = refs_copies_unlock;
	sbi->copies.lock_ctx = &sbi->copies_lock;
	for (i = 0; i < o->ncopy; i++) {
		struct block_device *b;
		struct refs_dev *view;

		ret = refs_view_open(o->copy[i], &view);
		if (ret == -EROFS)
			return invalfc(fc, "copy=%s: a writable device (attach views read-only)",
				       o->copy[i]);
		if (ret)
			return invalfc(fc, "copy=%s: cannot be opened (%d)",
				       o->copy[i], ret);
		sbi->copies.dev[i] = view;
		sbi->copies.name[i] = o->copy[i];
		sbi->copies.n = i + 1;
		b = refs_view_bdev(view);
		if (b->bd_dev == sb->s_bdev->bd_dev)
			return invalfc(fc, "copy=%s: the volume's own device",
				       o->copy[i]);
		for (j = 0; j < i; j++)
			if (refs_view_bdev(sbi->copies.dev[j])->bd_dev ==
			    b->bd_dev)
				return invalfc(fc, "copy=%s: named twice",
					       o->copy[i]);
		if (bdev_logical_block_size(b) !=
		    bdev_logical_block_size(sb->s_bdev))
			return invalfc(fc, "copy=%s: another logical block size",
				       o->copy[i]);
		/* refs_view_read() reads one page at a time */
		if (bdev_logical_block_size(b) > PAGE_SIZE)
			return invalfc(fc, "copy=%s: a logical block larger than a page",
				       o->copy[i]);
	}
	return 0;
}

static void refs_free_sbi(struct refs_sb_info *sbi)
{
	unsigned int i;

	if (!sbi)
		return;
#ifdef REFS_FS_WRITE
	refs_kwr_free(sbi);
	refs_wpend_free(&sbi->kept);
#endif
	refs_ns_close(sbi->ns);
	refs_volume_close(sbi->vol);
	refs_dev_put(sbi->dev);
	refs_copies_close(sbi);
	kvfree(sbi->upcase);
	refs_ino_map_free(sbi);
	kvfree(sbi->ra_buf);
	kfree(sbi->opts.sdir);
	for (i = 0; i < sbi->opts.ncopy; i++)
		kfree(sbi->opts.copy[i]);
	kfree(sbi);
}

static int refs_sdir_check(struct super_block *sb,
			   const struct refs_entry *root);

/*
 * A read-write mount or remount (spec 038 FR-002, spec 034 FR-033 to
 * FR-036, spec 042 FR-004, FR-005, FR-014): refused without the writer,
 * with nocsum, force_version or checkpoint=older, or by the mount gates;
 * each refusal is one line naming its reason, and the mount fails with
 * EROFS. Then the writer starts on the volume and namespace of @sb and
 * one info line says so.
 */
static int refs_write_start(struct super_block *sb, struct fs_context *fc)
{
	/*
	 * spec 091 on 2.x: the older checkpoint is a read-only view; the
	 * writer would start on the newest one (IMPL-NOTES-2x.md)
	 */
	if (REFS_SB(sb)->opts.older_ckpt) {
		errorfc(fc,
			"%pg: read-write refused: not supported yet: checkpoint=older; mount with -o ro to read",
			sb->s_bdev);
		return -EROFS;
	}
#ifdef REFS_FS_WRITE
	struct refs_sb_info *sbi = REFS_SB(sb);
	unsigned int flags = REFS_WGATE_RW;
	u64 clock = 0;
	char *msg;
	int ret;

	if (sbi->opts.nocsum || sbi->opts.force_version) {
		errorfc(fc,
			"%pg: read-write refused: not supported yet: %s with writing; mount with -o ro to read",
			sb->s_bdev, sbi->opts.nocsum ? "nocsum" : "force_version");
		return -EROFS;
	}
	msg = kzalloc(REFS_WGATE_MSG_LEN, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;
	if (bdev_read_only(sb->s_bdev))
		flags |= REFS_WGATE_RODEV;
	mutex_lock(&sbi->lock);
	/*
	 * spec 042 FR-006, spec 041 FR-002: the refusals a replay cannot
	 * change first; then a volume not shut down cleanly is replayed
	 * (a refusal fails the mount with 041's line, the volume left as it
	 * was, or as at a cut before the discard); then the gates on the
	 * replayed state, where
	 * refs_wgate_unclean() refuses what the replay does not cover and
	 * accepts the discard checkpoint the replay wrote (041 FR-003)
	 */
	ret = refs_wgate_early(sbi->vol, flags, msg, REFS_WGATE_MSG_LEN);
	if (!ret) {
		ret = refs_kreplay_rw(sb, fc, &clock);
		if (ret)
			goto out;
		ret = refs_wgate_mount_replayed(sbi->vol, flags, clock, msg,
						REFS_WGATE_MSG_LEN);
	}
	if (ret) {
		errorfc(fc, "%pg: read-write refused: %s; mount with -o ro to read",
			sb->s_bdev, msg[0] ? msg : "the write gates failed");
		ret = -EROFS;
	} else {
		sbi->replay_clock = clock;
		ret = refs_kwr_start(sb);
		sbi->replay_clock = 0;
		if (ret) {
			errorfc(fc,
				"%pg: read-write refused: not supported yet: %s (%d); mount with -o ro to read",
				sb->s_bdev, ret == -EUCLEAN ?
				"a volume that was not shut down cleanly" :
				ret == -EOPNOTSUPP ? "writing this volume" :
				"the writer could not start", ret);
			ret = -EROFS;
		}
	}
	if (!ret)
		pr_info("refs: %pg: mounted read-write (ReFS %u.%u, commit=%u s)\n",
			sb->s_bdev, sbi->vol->vbr.major, sbi->vol->vbr.minor,
			sbi->opts.commit_s);
out:
	mutex_unlock(&sbi->lock);
	kfree(msg);
	return ret;
#else
	errorfc(fc, "%pg: read-write: built without write support (CONFIG_REFS_FS_WRITE)",
		sb->s_bdev);
	return -EROFS;
#endif
}

/* Spec 042 FR-008: one notice for each mount that gives the alias */
static void refs_alias_notice(struct super_block *sb, bool ro)
{
	pr_notice("refs: %pg: %s is no longer needed: it is an alias of rw since 2.2%s\n",
		  sb->s_bdev, REFS_WGATE_OPTION, ro ? "; ignored with ro" : "");
}

/*
 * Spec 095: the volume label for FS_IOC_GETFSLABEL (3.4, 3.7, 3.14; ""
 * elsewhere or when it cannot be read, logged by the core) and the UUID
 * for FS_IOC_GETFSUUID: the volume serial number (F-VBR-015), 8 bytes.
 * Read once at mount; the writer changes neither (setting the label is
 * out of scope, spec 095 FR-005).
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
	for (i = 0; i < 8; i++)
		serial[i] = sbi->vol->vbr.serial >> (8 * i);
	mutex_unlock(&sbi->lock);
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
	if (!sbi->opts.commit_s)
		sbi->opts.commit_s = REFS_COMMIT_DEFAULT;
	o->sdir = NULL;		/* now the superblock's */
	memset(o->copy, 0, sizeof(o->copy));	/* also copy= */
	o->ncopy = 0;
	sbi->sdir = sbi->opts.sdir ? sbi->opts.sdir : REFS_MAP_STREAM_DIR;
	/* without it readahead goes page by page: slower, still correct */
	sbi->ra_buf = kvmalloc(REFS_RA_BUF, GFP_KERNEL);
	sb->s_fs_info = sbi;
	sb->s_flags |= SB_NOATIME;
	if (!o->want_rw)
		sb->s_flags |= SB_RDONLY;	/* refs_get_tree() made it so */
	/* no device node of a volume ever opens a host device (spec 018) */
	sb->s_iflags |= SB_I_NODEV;
	sb->s_magic = REFS_SUPER_MAGIC;
	sb->s_op = &refs_sops;
	set_default_d_op(sb, &refs_dentry_ops);
	sb->s_xattr = refs_xattr_handlers;
	/*
	 * spec 094: file handles; also on a writable mount, where fanotify's
	 * FAN_FS_ERROR (spec 093) needs them, but no handle resolves while
	 * the writer runs (refs_export.c, IMPL-NOTES-2x.md)
	 */
	sb->s_export_op = &refs_export_ops;
	sb->s_time_gran = 100;
	sb->s_maxbytes = MAX_LFS_FILESIZE;

	ret = refs_bdev_create(sb->s_bdev, &sbi->dev);
	if (!ret)
		ret = refs_copies_open(sb, fc);
	oo.copies = sbi->copies.n ? &sbi->copies : NULL;
	/* spec 041 R1: a read-only mount with replay reads the overlay */
	if (!ret && o->replay && !o->want_rw) {
		if (o->older_ckpt)
			return invalfc(fc, "replay is not with checkpoint=older");
#ifdef REFS_FS_WRITE
		ret = refs_kreplay_r1(sb, fc);
#else
		errorfc(fc, "%pg: replay: built without write support (CONFIG_REFS_FS_WRITE)",
			sb->s_bdev);
		ret = -EROFS;
#endif
	}
	if (!ret)
		ret = refs_volume_open(sbi->dev, &oo, &sbi->vol);
	if (ret) {
		/* not ReFS at all (-EINVAL): silent, as other probing filesystems */
		if (ret != -EINVAL && !(fc->sb_flags & SB_SILENT))
			errorfc(fc, "%pg: volume cannot be opened (%d)", sb->s_bdev,
				ret);
		return ret;
	}
	if (o->exp_write)
		refs_alias_notice(sb, o->ro_said);
#ifndef REFS_FS_WRITE
	if (o->want_rw)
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
	refs_mount_volinfo(sb);
	/* spec 091: the copy and both clocks, as refs-info names them */
	if (o->older_ckpt)
		pr_info("refs: %pg: mounted as of the older checkpoint (copy %d, clock %llu; newest clock %llu)\n",
			sb->s_bdev, sbi->vol->ck.copy,
			(unsigned long long)sbi->vol->ck.clock,
			(unsigned long long)sbi->vol->ck.other_clock);
	ret = refs_sdir_check(sb, &root);
	if (!ret && !sb_rdonly(sb))
		ret = refs_write_start(sb, fc);
#ifdef REFS_FS_WRITE
	/*
	 * spec 042 FR-003: mount(2) cannot tell rw from nothing (mount(8)
	 * in its legacy mode strips it); such a plain mount says how to
	 * write. A read-only build's plain mounts say nothing (FR-004).
	 */
	if (!ret && fc->oldapi && !o->ro_said && !o->want_rw)
		pr_info("refs: %pg: mounted read-only; mount(2) cannot pass rw: add -o %s to write\n",
			sb->s_bdev, REFS_WGATE_OPTION);
#endif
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

/*
 * Spec 042 FR-002: the mount asked for writing when it gave the VFS flag
 * "rw" (the new mount API's flag, or "rw" in the mount(2) data: SB_RDONLY
 * in the mask, not in the flags) or the alias experimental_write, and not
 * "ro". Otherwise the device is opened read-only (FR-001).
 */
static int refs_get_tree(struct fs_context *fc)
{
	struct refs_mount_opts *o = fc->fs_private;
	bool ro = fc->sb_flags & SB_RDONLY;

	o->ro_said = ro;
	o->want_rw = refs_wgate_asked(ro, fc->sb_flags_mask & SB_RDONLY,
				      o->exp_write);
	if (!o->want_rw)
		fc->sb_flags |= SB_RDONLY;
	return get_tree_bdev(fc, refs_fill_super);
}

/*
 * Remount (spec 038 plan, remount rules; spec 042 FR-013): options were
 * checked by refs_parse_param(); only the request for writing and commit=
 * are applied. A remount asks for writing with the VFS flag "rw" (the new
 * mount API's flag; a mount(2) remount without MS_RDONLY states it by
 * definition) or the alias experimental_write; "ro" wins; a remount that
 * says neither keeps ro or rw. This is the super block's mode: a
 * reconfigure through fspick() leaves the mount's own read-only flag (set
 * by a mount(2) remount with MS_RDONLY) to mount_setattr(), as for any
 * file system.
 *   ro -> rw: FR-002's checks and the writer start; a volume that was not
 *     shut down cleanly is refused (its redo log is replayed only by a
 *     fresh mount, Q-007);
 *   rw -> ro: write back, commit, the clean dismount (FR-004);
 *   rw -> rw: commit= may change;
 *   any -> rw with nocsum, force_version or checkpoint=older: refused
 *     with EROFS.
 */
static int refs_reconfigure(struct fs_context *fc)
{
	struct super_block *sb = fc->root->d_sb;
	struct refs_mount_opts *o = fc->fs_private;
	struct refs_sb_info *sbi = REFS_SB(sb);
	bool is_rw = !sb_rdonly(sb), want_rw = is_rw;
	bool ro = (fc->sb_flags_mask & SB_RDONLY) && (fc->sb_flags & SB_RDONLY);
	int ret;

	/* spec 056 FR-025: a remount keeps the views of the mount */
	if (o->ncopy) {
		unsigned int i;
		bool same = o->ncopy == sbi->opts.ncopy;

		for (i = 0; same && i < o->ncopy; i++)
			same = !strcmp(o->copy[i], sbi->opts.copy[i]);
		if (!same)
			return invalfc(fc, "copy=: a remount cannot change the views");
	}
	if (fc->sb_flags_mask & SB_RDONLY) {
		want_rw = !ro;
	} else if (o->exp_write) {
		/*
		 * the alias asks for writing (a reconfigure of the new mount
		 * API that set no rw flag): the VFS applies it as that flag
		 * after this call, so the super block's mode follows the writer
		 */
		want_rw = true;
		fc->sb_flags &= ~SB_RDONLY;
		fc->sb_flags_mask |= SB_RDONLY;
	}
	if (o->exp_write)
		refs_alias_notice(sb, ro);
	/* the plan's remount table: nocsum or force_version with rw */
	if (want_rw && (o->nocsum || o->force_version)) {
		errorfc(fc,
			"%pg: read-write refused: not supported yet: %s with writing; mount with -o ro to read",
			sb->s_bdev, o->nocsum ? "nocsum" : "force_version");
		return -EROFS;
	}
	/* spec 091: a mount of the older checkpoint stays read-only */
	if (want_rw && (o->older_ckpt || sbi->opts.older_ckpt)) {
		errorfc(fc,
			"%pg: read-write refused: not supported yet: checkpoint=older; mount with -o ro to read",
			sb->s_bdev);
		return -EROFS;
	}
	if (want_rw && !is_rw) {
#ifdef REFS_FS_WRITE
		bool unclean;

		refs_kwr_free(sbi);
		/*
		 * the gates read the last writer's clean dismount: until the
		 * reload the super block's volume is the checkpoint before it,
		 * without a payload, which looks like a volume that needs a
		 * replay
		 */
		mutex_lock(&sbi->lock);
		ret = refs_kwr_reload(sb);
		unclean = !ret && sbi->vol->ck.unclean &&
			  !refs_wver_rf1x(refs_wver_key(&sbi->vol->vbr));
		mutex_unlock(&sbi->lock);
		if (ret) {
			errorfc(fc, "%pg: the volume cannot be opened again (%d)",
				sb->s_bdev, ret);
			return -EROFS;
		}
		/* spec 041 FR-005: a replay needs a fresh read-write mount */
		ret = refs_kreplay_remount(sb, fc);
		if (ret)
			return ret;
		/*
		 * FR-013, Q-007: a replay would change what the read-only
		 * mount has cached; only a fresh read-write mount replays.
		 * A ReFS 1.x checkpoint names no log (F-V1X-009): what was
		 * read is what is written on, and the gates decide (spec 057
		 * FR-009)
		 */
		if (unclean) {
			errorfc(fc,
				"%pg: the volume needs its redo log replayed: unmount it and mount it with -o rw",
				sb->s_bdev);
			return -EROFS;
		}
#endif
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

	if (o) {
		unsigned int i;

		kfree(o->sdir);
		for (i = 0; i < o->ncopy; i++)
			kfree(o->copy[i]);
	}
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
	/*
	 * idmapped mounts (spec 092): getattr, permission and setattr take
	 * the idmap; the writer stores no owners (IMPL-NOTES-2x.md)
	 */
	.fs_flags = FS_REQUIRES_DEV | FS_ALLOW_IDMAP,
};
MODULE_ALIAS_FS("refs");
