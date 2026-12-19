// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_dir.c - lookup and directory listing of the kernel driver (spec
 * 008 FR-010, T007). Lookup goes through refs_ns_lookup() with the
 * volume's case rules; a listing is read once at open (refs_ns_list())
 * and served by position. Names appear in the tools' display form.
 */
#include <linux/fs.h>
#include <linux/slab.h>

#include "refs_fs.h"
#ifdef REFS_FS_WRITE
#include "refs_kwr.h"
#endif
#include "refs_reparse.h"
#include "refs_le.h"
#include "refs_name.h"

static struct dentry *refs_lookup(struct inode *dir, struct dentry *dentry,
				  unsigned int flags)
{
	struct refs_sb_info *sbi = REFS_SB(dir->i_sb);
	struct inode *inode = NULL;
	struct refs_entry e;
	u8 *name16, *stored;
	size_t units;
#ifdef REFS_FS_WRITE
	bool changed = false;
#endif
	int ret;

	if (dentry->d_name.len > NAME_BYTES)
		return ERR_PTR(-ENAMETOOLONG);
	name16 = kmalloc(4 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!name16)
		return ERR_PTR(-ENOMEM);
	stored = name16 + 2 * REFS_NS_NAME_MAX;
	mutex_lock(&sbi->lock);
	/*
	 * The stream folder in the root (spec 009 clarification 1), matched
	 * by the dcache's own rule: a case-insensitive root folds case, or a
	 * wrong-case lookup would cache a negative dentry equal to the real
	 * name (review finding 20)
	 */
	if (sbi->sdir_shown && dir == d_inode(dir->i_sb->s_root) &&
	    refs_display_eq(sbi->upcase, !REFS_I(dir)->case_sensitive,
			    dentry->d_name.name, dentry->d_name.len,
			    sbi->sdir, strlen(sbi->sdir))) {
		inode = refs_iget_virt(dir->i_sb, REFS_K_MIRROR,
				       &REFS_I(dir)->e, 0, NULL, 0, 0);
		mutex_unlock(&sbi->lock);
		kfree(name16);
		return d_splice_alias(inode, dentry);
	}
	ret = refs_display_to_utf16(dentry->d_name.name, dentry->d_name.len,
				    name16, REFS_NS_NAME_MAX, &units);
	if (ret || !units) {
		ret = -ENOENT;	/* no stored name is spelt like this */
	} else {
#ifdef REFS_FS_WRITE
		/* the open transaction's view while it holds changes */
		ret = refs_kns_lookup(dir, name16, (u16)units, &e, stored,
				      &changed);
#else
		ret = refs_ns_lookup(sbi->ns, REFS_I(dir)->e.dir_id, name16,
				     units, &e, stored);
#endif
#ifdef REFS_FS_WRITE
		/* a name unlinked while open is hidden (spec 038 T010) */
		if (!ret && refs_kns_hidden(sbi, REFS_I(dir)->e.dir_id, name16,
					    units))
			ret = -ENOENT;
#endif
		if (!ret && e.rec_err)
			ret = e.rec_err;
	}
	if (!ret)
		inode = refs_iget(dir->i_sb, &e, refs_dentry_depth(dentry));
	/*
	 * the writer addresses it by the parent and name it was first found
	 * by (spec 038; refs_iget() gave an inode without one this entry)
	 */
	if (!ret && !IS_ERR(inode) && !REFS_I(inode)->wpdir)
		REFS_I(inode)->wpdir = REFS_I(dir)->e.dir_id;
#ifdef REFS_FS_WRITE
	/* changed in the open transaction: its reads commit first */
	if (!ret && !IS_ERR(inode) && changed)
		refs_kns_mark(inode);
#endif
	mutex_unlock(&sbi->lock);
	kfree(name16);
	if (ret == -ENOENT)
		return d_splice_alias(NULL, dentry);
	if (ret) {
		refs_report_err(dir, ret);	/* spec 093 */
		return ERR_PTR(ret == -EUCLEAN ? -EIO : ret);
	}
	return d_splice_alias(inode, dentry);
}

#ifdef REFS_FS_WRITE
/*
 * ->create lost its "excl" argument in a 7.x kernel (7.3.5 has the four
 * argument form, 7.0.14 the five): the form this kernel's
 * inode_operations has is picked by its type, not by a version number
 */
static int refs_dir_create4(REFS_IDMAP_CONST struct mnt_idmap *idmap,
			    struct inode *dir,
			    struct dentry *dentry, umode_t mode)
{
	return refs_kns_create(idmap, dir, dentry, mode, false);
}

#define REFS_CREATE5 __builtin_types_compatible_p(			\
	typeof(((const struct inode_operations *)NULL)->create),	\
	typeof(refs_kns_create) *)

/*
 * open(2) of a name not in the dcache, or not there (spec 038): the
 * lookup as ->lookup does it; with O_CREAT on a name that does not exist
 * the create and the open are one handle, whose change journal reasons
 * start with "File create" (refs_kns_create_open(), F-WR-032). The VFS
 * clears O_CREAT on a read-only mount (EROFS) before calling this.
 */
static int refs_atomic_open(struct inode *dir, struct dentry *dentry,
			    struct file *file, unsigned int flags,
			    umode_t mode)
{
	struct dentry *res = NULL;
	int ret;

	if (d_in_lookup(dentry)) {
		res = refs_lookup(dir, dentry, 0);
		if (IS_ERR(res))
			return PTR_ERR(res);
		if (res)
			dentry = res;
	}
	if (!(flags & O_CREAT) || d_really_is_positive(dentry))
		return finish_no_open(file, res);
	ret = refs_kns_create_open(dir, dentry, file);
	dput(res);
	return ret;
}
#endif

/*
 * The changes (spec 038 T008) are in every build with the writer: on a
 * read-only mount the VFS refuses them (EROFS) before calling them
 */
const struct inode_operations refs_dir_iops = {
	.lookup = refs_lookup,
	.getattr = refs_getattr,
	.listxattr = refs_listxattr,
#ifdef REFS_FS_WRITE
	.setattr = refs_kns_setattr,
	.create = __builtin_choose_expr(REFS_CREATE5, refs_kns_create,
					refs_dir_create4),
	.atomic_open = refs_atomic_open,
	.mkdir = refs_kns_mkdir,
	.symlink = refs_kns_symlink,
	.mknod = refs_kns_mknod,
	.unlink = refs_kns_unlink,
	.rmdir = refs_kns_rmdir,
	.rename = refs_kns_rename,
	.link = refs_kns_link,
#endif
	.fileattr_get = refs_fileattr_get,
};

/* One listed name: inode number, type, the display name */
struct refs_dirent {
	u64 ino;
	u8 type;
	u16 len;
	char name[];
};

/**
 * refs_entry_name() - the display name of an entry, if Linux can show it
 * @e: the entry
 * @buf: NAME_BYTES bytes for the name
 *
 * Return: its length, or 0 for a name that cannot be a Linux name ('/' or
 * NUL in it, a dot name; logged, rate-limited).
 */
size_t refs_entry_name(const struct refs_entry *e, char *buf)
{
	size_t len, i;

	for (i = 0; i < e->name_len; i++) {
		u16 u = refs_le16(e->name + 2 * i);

		if (!u || u == '/')
			break;
	}
	len = refs_utf16_to_display(e->name, e->name_len, buf, NAME_BYTES);
	if (i < e->name_len || !len || len >= NAME_BYTES ||
	    !strcmp(buf, ".") || !strcmp(buf, "..")) {
		pr_warn_ratelimited("refs: a name that cannot be a Linux name (\"%s\") is not shown\n",
				    buf);
		return 0;
	}
	return len;
}

/**
 * refs_dirlist_add() - add a name to a listing
 * @l: the listing
 * @name: the display name
 * @len: its length
 * @ino: the inode number
 * @type: the DT_ type
 *
 * Return: 0 or -ENOMEM.
 */
int refs_dirlist_add(struct refs_dirlist *l, const char *name, size_t len,
		     u64 ino, u8 type)
{
	struct refs_dirent *d;

	/*
	 * kvrealloc: past 524,288 entries the array no longer fits in one
	 * kmalloc (4 MiB), and a large directory could not be opened; the
	 * memory is charged to the opener's memory cgroup (review finding 4)
	 */
	if (l->n == l->max) {
		size_t m = l->max ? 2 * l->max : 64;
		struct refs_dirent **p = kvrealloc(l->d, size_mul(m, sizeof(*p)),
						   GFP_KERNEL_ACCOUNT);

		if (!p)
			return -ENOMEM;
		l->d = p;
		l->max = m;
	}
	d = kmalloc(struct_size(d, name, len + 1), GFP_KERNEL_ACCOUNT);
	if (!d)
		return -ENOMEM;
	d->ino = ino;
	d->type = type;
	d->len = len;
	memcpy(d->name, name, len);
	d->name[len] = 0;
	l->d[l->n++] = d;
	return 0;
}

/* The d_type of an entry (spec 018: sockets, WSL's types) */
static unsigned char refs_dtype(const struct refs_entry *e)
{
	switch (refs_entry_ftype(e)) {
	case REFS_FT_LINK:
	case REFS_FT_LXLINK:
		return DT_LNK;
	case REFS_FT_DIR:
		return DT_DIR;
	case REFS_FT_SOCK:
		return DT_SOCK;
	case REFS_FT_FIFO:
		return DT_FIFO;
	case REFS_FT_CHR:
		return DT_CHR;
	case REFS_FT_BLK:
		return DT_BLK;
	default:
		return DT_REG;
	}
}

static int refs_collect(void *ctx, const struct refs_entry *e)
{
	struct refs_dirlist *l = ctx;
	size_t len = refs_entry_name(e, l->buf);
	u64 ino;

	if (!len)
		return 0;
#ifdef REFS_FS_WRITE
	if (refs_kns_hidden(l->sbi, l->dir_id, e->name, e->name_len))
		return 0;
#endif
	ino = refs_ino_of(l->sbi, e);
	if (!ino)
		return -ENOMEM;
	return refs_dirlist_add(l, l->buf, len, ino,
				refs_dtype(e));
}

/**
 * refs_dirlist_new() - an empty listing with its name buffer
 *
 * Return: the listing, or NULL.
 */
struct refs_dirlist *refs_dirlist_new(void)
{
	struct refs_dirlist *l = kzalloc(sizeof(*l), GFP_KERNEL_ACCOUNT);

	if (!l)
		return NULL;
	l->buf = kmalloc(NAME_BYTES, GFP_KERNEL_ACCOUNT);
	if (!l->buf) {
		kfree(l);
		return NULL;
	}
	refcount_set(&l->ref, 1);
	return l;
}

/* Another reference to a built listing */
struct refs_dirlist *refs_dirlist_get(struct refs_dirlist *l)
{
	refcount_inc(&l->ref);
	return l;
}

/* Drop a reference; the last one frees the listing */
void refs_dirlist_free(struct refs_dirlist *l)
{
	size_t i;

	if (!l || !refcount_dec_and_test(&l->ref))
		return;
	for (i = 0; i < l->n; i++)
		kfree(l->d[i]);
	kvfree(l->d);
	kfree(l->buf);
	kfree(l);
}

static int refs_dir_open(struct inode *inode, struct file *file)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_dirlist *l;
	int ret;

	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	/* a read-write mount: the open changes first when they changed this
	 * directory, a listing of an older volume is built again (spec 038)
	 */
	refs_kns_settle(inode);
	if (ri->mirror && ri->mgen != sbi->vgen) {
		refs_dirlist_free(ri->mirror);
		ri->mirror = NULL;
	}
#endif
	/*
	 * Built once per directory and shared, as a mirror's (the volume does
	 * not change while mounted): later opens neither rebuild it under the
	 * lock nor hold a copy each (review finding 4)
	 */
	if (ri->mirror) {
		file->private_data = refs_dirlist_get(ri->mirror);
		mutex_unlock(&sbi->lock);
		return 0;
	}
	l = refs_dirlist_new();
	if (!l) {
		mutex_unlock(&sbi->lock);
		return -ENOMEM;
	}
	l->sbi = sbi;
	l->dir_id = ri->e.dir_id;
	ret = refs_ns_list(sbi->ns, ri->e.dir_id, 0, refs_collect, l);
	/* the stream folder in the root (spec 009 clarification 1) */
	if (!ret && sbi->sdir_shown && inode == d_inode(inode->i_sb->s_root))
		ret = refs_dirlist_add(l, sbi->sdir, strlen(sbi->sdir),
				       refs_virt_ino(REFS_K_MIRROR,
						     &REFS_I(inode)->e, NULL, 0),
				       DT_DIR);
	if (!ret) {
		ri->mirror = refs_dirlist_get(l);
		ri->mgen = sbi->vgen;
	}
	mutex_unlock(&sbi->lock);
	if (ret) {
		refs_dirlist_free(l);
		refs_report_err(inode, ret);	/* spec 093 */
		return ret == -EUCLEAN ? -EIO : ret;
	}
	file->private_data = l;
	return 0;
}

int refs_dir_release(struct inode *inode, struct file *file)
{
	refs_dirlist_free(file->private_data);
	return 0;
}

/* Positions: 0 ".", 1 "..", 2 + i the listing's entry i */
int refs_iterate(struct file *file, struct dir_context *ctx)
{
	struct refs_dirlist *l = file->private_data;

	if (!dir_emit_dots(file, ctx))
		return 0;
	while (ctx->pos - 2 < l->n) {
		struct refs_dirent *d = l->d[ctx->pos - 2];

		if (!dir_emit(ctx, d->name, d->len, d->ino, d->type))
			return 0;
		ctx->pos++;
	}
	return 0;
}

#ifdef REFS_FS_WRITE
/* fsync of a directory commits (spec 038 FR-011) */
static int refs_dir_fsync(struct file *file, loff_t start, loff_t end,
			  int datasync)
{
	return refs_kwr_sync(file_inode(file)->i_sb);
}
#endif

const struct file_operations refs_dir_fops = {
	.open = refs_dir_open,
	.unlocked_ioctl = refs_ioctl,	/* spec 095 */
	.compat_ioctl = compat_ptr_ioctl,
#ifdef REFS_FS_WRITE
	.fsync = refs_dir_fsync,
#endif
	.release = refs_dir_release,
	.iterate_shared = refs_iterate,
	.llseek = generic_file_llseek,
	.read = generic_read_dir,
};
