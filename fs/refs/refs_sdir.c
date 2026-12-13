// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_sdir.c - the stream folder of the kernel driver (spec 009 T006):
 * the mirror of a directory (its subdirectories, its other entries with
 * named streams, its ":" folder when it has streams of its own) and the
 * folder of one entry's streams, whose files are the streams, with a
 * ":snapshots" folder holding one file per stream snapshot (spec 014). Every core
 * call holds the volume lock; a listing is read once at open, as for
 * real directories. A mirror's listing costs a stream check of every
 * entry, so it is built on the first open and kept on the inode for the
 * next ones (spec 012 T008: a warm tree walk of a 10,000-file volume
 * parsed about 52,000 pages for the mirrors alone).
 *
 * Read-write mounts (spec 038; spec 042 FR-020): a commit of the writer
 * changes the volume under these inodes. A mirror's listing is built again
 * after one (mgen). A virtual inode keeps its owner's entry, which locates
 * the owner's record by a name or a file number that a rename, a move or a
 * second name of the owner changes (in the worst case to another file's
 * record): after a commit, every use first finds the owner again by its
 * identity (refs_sdir_owner(): a directory by its object ID, a file among
 * the names of the directory it was found in), and an owner no longer
 * there answers -ENOENT. The names of the stream folder are looked up
 * again after a commit (refs_sdir_revalidate()), so a path names the
 * owner that has that name now.
 */
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/slab.h>

#include "refs_fs.h"
#include "refs_name.h"

/**
 * refs_has_streams() - does an entry have a stream Linux shows
 * @sbi: the volume
 * @e: the entry
 *
 * Return: true if so; a stream layer error counts as none.
 */
bool refs_has_streams(struct refs_sb_info *sbi, const struct refs_entry *e)
{
	bool has = false;

	return !refs_map_has_streams(sbi->ns, e, &has) && has;
}

struct sfind {
	const char *name;
	size_t len;
	u8 *name16;		/* 2 * REFS_NS_NAME_MAX bytes */
	u16 units;
	u64 size;
	bool found;
};

static int sfind_one(void *ctx, const struct refs_map_stream *ms)
{
	struct sfind *f = ctx;

	if (ms->len != f->len || memcmp(ms->name, f->name, f->len) ||
	    ms->se->name_len > REFS_NS_NAME_MAX)
		return 0;
	memcpy(f->name16, ms->se->name, 2U * ms->se->name_len);
	f->units = ms->se->name_len;
	f->size = ms->se->size;
	f->found = true;
	return REFS_ITER_STOP;
}

static int find_named(struct refs_sb_info *sbi, const struct refs_entry *e,
		      bool snap, const char *name, size_t len, u8 *name16,
		      u16 *units, u64 *size)
{
	struct sfind f = { name, len, name16 };
	int ret;

	ret = snap ? refs_map_snapshots(sbi->ns, e, sfind_one, &f) :
		     refs_map_streams(sbi->ns, e, sfind_one, &f);
	if (ret == REFS_ITER_STOP)
		ret = 0;
	if (ret)
		return ret;
	if (!f.found)
		return -ENOENT;
	*units = f.units;
	*size = f.size;
	return 0;
}

static int found_snap(void *ctx, const struct refs_map_stream *ms)
{
	*(bool *)ctx = true;
	return REFS_ITER_STOP;
}

/* Does a file have a snapshot Linux shows? An error counts as none */
static bool has_snapshots(struct refs_sb_info *sbi, const struct refs_entry *e)
{
	bool has = false;

	if (e->is_dir)
		return false;
	return !refs_map_snapshots(sbi->ns, e, found_snap, &has) && has;
}

/**
 * refs_find_stream() - the stream of an entry that Linux shows as a name
 * @sbi: the volume (lock held)
 * @e: the entry
 * @name: the display name
 * @len: its length
 * @name16: set to the stored name; 2 * REFS_NS_NAME_MAX bytes
 * @units: set to its length in code units
 * @size: set to the stream's size
 *
 * Return: 0, -ENOENT, or the stream layer's error.
 */
int refs_find_stream(struct refs_sb_info *sbi, const struct refs_entry *e,
		     const char *name, size_t len, u8 *name16, u16 *units,
		     u64 *size)
{
	return find_named(sbi, e, false, name, len, name16, units, size);
}

/* The inode @name names in folder @dir, or -ENOENT; volume lock held */
static struct inode *refs_sdir_find(struct inode *dir, const struct qstr *name,
				    u8 *name16, u8 *stored)
{
	struct refs_sb_info *sbi = REFS_SB(dir->i_sb);
	struct refs_inode_info *ri = REFS_I(dir);
	struct refs_entry e;
	size_t units;
	int ret;

	/* a stream of the owner, its ":snapshots" folder, a snapshot */
	if (ri->kind == REFS_K_SLIST || ri->kind == REFS_K_SNAPLIST) {
		bool snap = ri->kind == REFS_K_SNAPLIST;
		u16 sunits;
		u64 ssize;

		if (!snap && name->len == sizeof(REFS_MAP_SNAPDIR) - 1 &&
		    !memcmp(name->name, REFS_MAP_SNAPDIR, name->len)) {
			if (!has_snapshots(sbi, &ri->e))
				return ERR_PTR(-ENOENT);
			return refs_iget_virt(dir->i_sb, REFS_K_SNAPLIST, &ri->e,
					      ri->odir, NULL, 0, 0);
		}
		ret = find_named(sbi, &ri->e, snap, name->name, name->len,
				 name16, &sunits, &ssize);
		if (ret)
			return ERR_PTR(ret);
		return refs_iget_virt(dir->i_sb,
				      snap ? REFS_K_SNAPFILE : REFS_K_SFILE,
				      &ri->e, ri->odir, name16, sunits, ssize);
	}
	/* a mirror: its ":" folder, a subfolder, a file's folder */
	if (name->len == 1 && name->name[0] == ':') {
		if (!refs_has_streams(sbi, &ri->e))
			return ERR_PTR(-ENOENT);
		return refs_iget_virt(dir->i_sb, REFS_K_SLIST, &ri->e, 0, NULL,
				      0, 0);
	}
	if (refs_display_to_utf16(name->name, name->len, name16,
				  REFS_NS_NAME_MAX, &units) || !units)
		return ERR_PTR(-ENOENT);
	ret = refs_ns_lookup(sbi->ns, ri->e.dir_id, name16, units, &e, stored);
	if (!ret && e.rec_err)
		ret = e.rec_err;
	if (ret)
		return ERR_PTR(ret);
	if (e.is_dir && !refs_entry_is_link(&e))
		return refs_iget_virt(dir->i_sb, REFS_K_MIRROR, &e, 0, NULL, 0,
				      0);
	if (!refs_has_streams(sbi, &e))
		return ERR_PTR(-ENOENT);
	return refs_iget_virt(dir->i_sb, REFS_K_SLIST, &e,
			      e.is_dir ? 0 : ri->e.dir_id, NULL, 0, 0);
}

#ifdef REFS_FS_WRITE
/**
 * refs_sdir_owner() - a virtual inode's owner as the volume has it now
 * @inode: an inode of the stream folder (others: nothing to do)
 *
 * Spec 042 FR-020 item 5: the owner's entry is found again when a commit
 * changed the volume since it was found (refs_sb_info.vgen): a directory
 * by its object ID (renames and moves keep it, F-NS-020), a file by its
 * identity among the names of the directory it was found in
 * (refs_ns_find_id(): a rename there or a second name keeps the identity).
 * The record's creation time must be the one it had: a deleted owner's
 * IDs given to a new file (3.4 numbers again) do not count. An owner not
 * found (deleted, or moved to another directory, which gives it a new
 * identity there) leaves the inode answering -ENOENT; its streams are
 * then reached through the owner's new place in the stream folder. A
 * read-only mount's volume never changes: nothing to do.
 *
 * Context: holds the volume lock.
 * Return: 0, -ENOENT, or another error of the core (tried again next time).
 */
int refs_sdir_owner(struct inode *inode)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_entry e;
	u8 *buf;
	int ret;

	if (ri->kind == REFS_K_REAL)
		return 0;
	if (ri->ogen == sbi->vgen)
		return ri->ogone ? -ENOENT : 0;
	if (ri->e.is_dir) {
		struct refs_record r;

		ret = refs_ns_stat_dir(sbi->ns, ri->e.dir_id, &r);
		if (!ret && !ri->e.rec_err && r.t.creation != ri->e.rec.t.creation)
			ret = -ENOENT;
		if (!ret) {
			ri->e.rec = r;
			ri->e.rec_err = 0;
		}
	} else {
		buf = kmalloc(2 * REFS_NS_NAME_MAX, GFP_NOFS);
		if (!buf)
			return -ENOMEM;
		ret = refs_ns_find_id(sbi->ns, ri->odir ? ri->odir : ri->e.dir_id,
				      &ri->id, ri->e.name, ri->e.name_len, &e,
				      buf);
		if (!ret && (e.rec_err ||
			     (!ri->e.rec_err &&
			      e.rec.t.creation != ri->e.rec.t.creation)))
			ret = e.rec_err && e.rec_err != -ENOENT ? e.rec_err :
			      -ENOENT;
		if (!ret)
			refs_kns_set_entry(inode, &e);
		kfree(buf);
	}
	if (ret && ret != -ENOENT && ret != -ENOTDIR)
		return ret;
	ri->ogen = sbi->vgen;
	ri->ogone = ret != 0;
	return ri->ogone ? -ENOENT : 0;
}
#endif

static struct dentry *refs_sdir_lookup(struct inode *dir, struct dentry *dentry,
				       unsigned int flags)
{
	struct refs_sb_info *sbi = REFS_SB(dir->i_sb);
	struct inode *inode;
	struct dentry *res;
	unsigned long gen;
	u8 *name16;
	int ret;

	if (dentry->d_name.len > NAME_BYTES)
		return ERR_PTR(-ENAMETOOLONG);
	name16 = kmalloc(4 * REFS_NS_NAME_MAX, GFP_KERNEL);
	if (!name16)
		return ERR_PTR(-ENOMEM);
	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	refs_kns_settle(dir);	/* the owner's streams as committed now */
#endif
	/* spec 042 FR-020: the folder's owner as the volume has it now */
	ret = refs_sdir_owner(dir);
	inode = ret ? ERR_PTR(ret) :
		refs_sdir_find(dir, &dentry->d_name, name16,
			       name16 + 2 * REFS_NS_NAME_MAX);
	gen = (unsigned long)sbi->vgen;
	mutex_unlock(&sbi->lock);
	kfree(name16);
	/* the volume this name was looked up in (refs_sdir_revalidate()) */
	dentry->d_fsdata = (void *)gen;
	if (inode == ERR_PTR(-ENOENT))
		return d_splice_alias(NULL, dentry);
	if (IS_ERR(inode) && PTR_ERR(inode) == -EUCLEAN)
		return ERR_PTR(-EIO);
	res = d_splice_alias(inode, dentry);
	if (!IS_ERR_OR_NULL(res))
		res->d_fsdata = (void *)gen;
	return res;
}

#ifdef REFS_FS_WRITE
/**
 * refs_sdir_revalidate() - is a name of the stream folder still right
 * @dir: its folder, an inode of the stream folder
 * @dentry: the name
 * @flags: the lookup flags
 *
 * Spec 042 FR-020: a name of the stream folder names an owner or a stream
 * as the volume had them at its lookup; a rename or a move of an owner
 * gives its name to another file or to none. Such a name is looked up
 * again (0) when a commit changed the volume since, or when the open
 * transaction holds changes (the lookup commits them first), as the
 * folder's listings are read again (refs_sdir_open()).
 *
 * Return: 1 when it is still right, 0 to look it up again, or -ECHILD
 * from an RCU walk that would have to take the volume lock.
 */
int refs_sdir_revalidate(struct inode *dir, struct dentry *dentry,
			 unsigned int flags)
{
	struct refs_sb_info *sbi = REFS_SB(dentry->d_sb);
	unsigned long gen = (unsigned long)dentry->d_fsdata;
	bool valid;

	if (gen != (unsigned long)READ_ONCE(sbi->vgen))
		return 0;
	if (sb_rdonly(dentry->d_sb))
		return 1;
	if (flags & LOOKUP_RCU)
		return -ECHILD;
	mutex_lock(&sbi->lock);
	valid = gen == (unsigned long)sbi->vgen && !refs_kns_changed(dir);
	mutex_unlock(&sbi->lock);
	return valid;
}
#endif

const struct inode_operations refs_sdir_iops = {
	.lookup = refs_sdir_lookup,
	.getattr = refs_getattr,
};

/* An entry of a mirror that is not a subfolder, kept for the stream check */
struct refs_pend {
	struct refs_pend *next;
	struct refs_entry e;
	u8 name16[];		/* at its own length (review N7) */
};

struct mirror_ctx {
	struct refs_dirlist *l;
	struct refs_pend *pend;
};

/* Subfolders at once; other entries after the listing (no nested reads) */
static int mirror_one(void *ctx, const struct refs_entry *e)
{
	struct mirror_ctx *mc = ctx;
	struct refs_pend *p;
	size_t len;

	if (e->rec_err)
		return 0;
	if (e->is_dir && !refs_entry_is_link(e)) {
		len = refs_entry_name(e, mc->l->buf);
		if (!len)
			return 0;
		return refs_dirlist_add(mc->l, mc->l->buf, len,
					refs_virt_ino(REFS_K_MIRROR, e, NULL, 0),
					DT_DIR);
	}
	/* charged to the opener, as the listings are (review N7, finding 4) */
	p = kmalloc(struct_size(p, name16, 2 * (size_t)e->name_len),
		    GFP_KERNEL_ACCOUNT);
	if (!p)
		return -ENOMEM;
	p->e = *e;
	memcpy(p->name16, e->name, 2 * e->name_len);
	p->e.name = p->name16;
	p->next = mc->pend;
	mc->pend = p;
	return 0;
}

static int mirror_list(struct refs_sb_info *sbi, struct refs_inode_info *ri,
		       struct refs_dirlist *l)
{
	struct mirror_ctx mc = { l, NULL };
	struct refs_pend *p;
	size_t len;
	int ret = 0;

	if (refs_has_streams(sbi, &ri->e))
		ret = refs_dirlist_add(l, ":", 1,
				       refs_virt_ino(REFS_K_SLIST, &ri->e, NULL, 0),
				       DT_DIR);
	if (!ret)
		ret = refs_ns_list(sbi->ns, ri->e.dir_id, REFS_NS_INFO,
				   mirror_one, &mc);
	while ((p = mc.pend)) {
		mc.pend = p->next;
		if (!ret && refs_has_streams(sbi, &p->e)) {
			len = refs_entry_name(&p->e, l->buf);
			if (len)
				ret = refs_dirlist_add(l, l->buf, len,
						       refs_virt_ino(REFS_K_SLIST,
								     &p->e, NULL, 0),
						       DT_DIR);
		}
		kfree(p);
	}
	return ret;
}

struct slist_ctx {
	struct refs_dirlist *l;
	const struct refs_entry *owner;
};

static int slist_one(void *ctx, const struct refs_map_stream *ms)
{
	struct slist_ctx *sc = ctx;

	return refs_dirlist_add(sc->l, ms->name, ms->len,
				refs_virt_ino(ms->se->snapshot ?
					      REFS_K_SNAPFILE : REFS_K_SFILE,
					      sc->owner, ms->se->name,
					      ms->se->name_len),
				DT_REG);
}

/* A file's stream folder: its streams, then ":snapshots" if it has any */
static int slist_list(struct refs_sb_info *sbi, struct refs_inode_info *ri,
		      struct slist_ctx *sc)
{
	int ret;

	if (ri->kind == REFS_K_SNAPLIST)
		ret = refs_map_snapshots(sbi->ns, &ri->e, slist_one, sc);
	else
		ret = refs_map_streams(sbi->ns, &ri->e, slist_one, sc);
	if (ret == REFS_ITER_STOP)
		ret = 0;
	if (!ret && ri->kind == REFS_K_SLIST && has_snapshots(sbi, &ri->e))
		ret = refs_dirlist_add(sc->l, REFS_MAP_SNAPDIR,
				       sizeof(REFS_MAP_SNAPDIR) - 1,
				       refs_virt_ino(REFS_K_SNAPLIST, &ri->e,
						     NULL, 0),
				       DT_DIR);
	return ret;
}

static int refs_sdir_open(struct inode *inode, struct file *file)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_dirlist *l;
	struct slist_ctx sc;
	int ret;

	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	/*
	 * a read-write mount: the open changes first (an inode of the stream
	 * folder counts as changed while anything is open), and a mirror
	 * listing of an older volume is built again, as refs_dir_open()
	 */
	refs_kns_settle(inode);
	if (ri->mirror && ri->mgen != sbi->vgen) {
		refs_dirlist_free(ri->mirror);
		ri->mirror = NULL;
	}
#endif
	/* spec 042 FR-020: the owner as the volume has it now */
	ret = refs_sdir_owner(inode);
	if (ret) {
		mutex_unlock(&sbi->lock);
		return ret;
	}
	/* a mirror's listing is built once and shared (spec 012 T008) */
	if (ri->kind == REFS_K_MIRROR && ri->mirror) {
		file->private_data = refs_dirlist_get(ri->mirror);
		mutex_unlock(&sbi->lock);
		return 0;
	}
	l = refs_dirlist_new();
	if (!l) {
		mutex_unlock(&sbi->lock);
		return -ENOMEM;
	}
	sc.l = l;
	sc.owner = &ri->e;
	if (ri->kind == REFS_K_MIRROR) {
		ret = mirror_list(sbi, ri, l);
		if (!ret) {
			ri->mirror = refs_dirlist_get(l);
			ri->mgen = sbi->vgen;
		}
	} else {
		ret = slist_list(sbi, ri, &sc);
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

const struct file_operations refs_sdir_fops = {
	.open = refs_sdir_open,
	.release = refs_dir_release,
	.iterate_shared = refs_iterate,
	.llseek = generic_file_llseek,
	.read = generic_read_dir,
};
