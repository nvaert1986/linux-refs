// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_inode.c - inodes of the kernel driver (spec 008 FR-011 to FR-013,
 * T007): one inode per file ID (every name of a hard-linked file shares
 * it, F-NS-019), attributes from the record, the birth time, and the
 * name comparison of case-insensitive directories.
 */
#include <linux/fs.h>
#include <linux/hash.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/stringhash.h>

#include "refs_compat.h"
#include "refs_ea.h"
#include "refs_fs.h"
#include "refs_name.h"
#include "refs_reparse.h"

#define FILETIME_UNIX	116444736000000000ULL

static struct kmem_cache *refs_inode_cachep;

static void refs_inode_init_once(void *p)
{
	struct refs_inode_info *ri = p;

	inode_init_once(&ri->vfs_inode);
}

int refs_inode_cache_init(void)
{
	refs_inode_cachep = kmem_cache_create("refs_inode_cache",
					      sizeof(struct refs_inode_info), 0,
					      SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT,
					      refs_inode_init_once);
	return refs_inode_cachep ? 0 : -ENOMEM;
}

void refs_inode_cache_destroy(void)
{
	rcu_barrier();		/* inodes freed by RCU first */
	kmem_cache_destroy(refs_inode_cachep);
}

struct inode *refs_alloc_inode(struct super_block *sb)
{
	struct refs_inode_info *ri = alloc_inode_sb(sb, refs_inode_cachep,
						     GFP_KERNEL);

	if (!ri)
		return NULL;
	ri->stream = NULL;	/* the slab reuses objects */
	ri->kind = REFS_K_REAL;
	ri->sname = NULL;
	ri->slen = 0;
	ri->mirror = NULL;
	ri->wpdir = 0;
	ri->wnew = 0;
	ri->wtx = 0;
	ri->sgen = 0;
	ri->mgen = 0;
	atomic_set(&ri->nopen, 0);
	ri->waits = 0;
	ri->over = 0;
	ri->last = U64_MAX;
	atomic_set(&ri->adding, 0);
	ri->pending = false;
	ri->wgone = false;
	ri->intg = false;
	ri->cz_known = false;	/* spec 090 */
	ri->cz = false;
	ri->odir = 0;		/* spec 042 */
	ri->ogen = 0;
	ri->ogone = false;
	return &ri->vfs_inode;
}

void refs_free_inode(struct inode *inode)
{
	kfree(REFS_I(inode)->sname);
	kmem_cache_free(refs_inode_cachep, REFS_I(inode));
}

void refs_evict_inode(struct inode *inode)
{
	truncate_inode_pages_final(&inode->i_data);
#ifdef REFS_FS_WRITE
	if (REFS_I(inode)->waits || REFS_I(inode)->over) {
		struct refs_sb_info *sbi = REFS_SB(inode->i_sb);

		mutex_lock(&sbi->lock);
		refs_kns_waits(inode, 0);
		mutex_unlock(&sbi->lock);
	}
	/* the last close of a file unlinked while open (spec 038 T010) */
	if (REFS_I(inode)->pending)
		refs_kns_evict(inode);
#endif
	refs_file_evict(inode);
	refs_dirlist_free(REFS_I(inode)->mirror);
	REFS_I(inode)->mirror = NULL;
	clear_inode(inode);
}

/**
 * refs_ft_ts() - a Windows FILETIME as a timespec64
 * @ft: 100-nanosecond intervals since 1601
 * @ts: the result
 */
void refs_ft_ts(u64 ft, struct timespec64 *ts)
{
	s64 t = (s64)(ft - FILETIME_UNIX);
	s32 rem;

	ts->tv_sec = div_s64_rem(t, 10000000, &rem);
	if (rem < 0) {
		ts->tv_sec--;
		rem += 10000000;
	}
	ts->tv_nsec = (long)rem * 100;
}

/* A file ID whose inode number comes from the per-mount table */
struct refs_ino_node {
	struct rb_node rb;
	u64 dir_id;
	u64 file_number;	/* 0 for a directory */
	bool is_dir;		/* part of the key: no file number is reserved */
	bool moved;		/* part of the key: a moved file's original ID */
	u64 ino;
};

static int refs_ino_cmp(u64 d1, u64 f1, bool dir, bool moved,
			const struct refs_ino_node *n)
{
	if (d1 != n->dir_id)
		return d1 < n->dir_id ? -1 : 1;
	if (dir != n->is_dir)
		return dir ? -1 : 1;
	if (moved != n->moved)
		return moved ? -1 : 1;
	if (f1 != n->file_number)
		return f1 < n->file_number ? -1 : 1;
	return 0;
}

/*
 * The table's entry of a file ID; with @make a new one (a counter number)
 * when it has none. NULL when it has none, or out of memory.
 */
static struct refs_ino_node *refs_ino_node_of(struct refs_sb_info *sbi,
					      u64 dir_id, u64 fnum, bool dir,
					      bool moved, bool make)
{
	struct rb_node **p = &sbi->ino_map.rb_node, *parent = NULL;
	struct refs_ino_node *n;
	int c;

	while (*p) {
		n = rb_entry(*p, struct refs_ino_node, rb);
		parent = *p;
		c = refs_ino_cmp(dir_id, fnum, dir, moved, n);
		if (!c)
			return n;
		p = c < 0 ? &(*p)->rb_left : &(*p)->rb_right;
	}
	if (!make)
		return NULL;
	/* charged to the memory cgroup that first meets the file ID */
	n = kmalloc(sizeof(*n), GFP_KERNEL_ACCOUNT);
	if (!n)
		return NULL;
	n->dir_id = dir_id;
	n->file_number = fnum;
	n->is_dir = dir;
	n->moved = moved;
	n->ino = BIT_ULL(62) | ++sbi->ino_next;
	rb_link_node(&n->rb, parent, p);
	rb_insert_color(&n->rb, &sbi->ino_map);
	return n;
}

/* The table's number for a file ID, made when new; 0 when out of memory */
static u64 refs_ino_mapped(struct refs_sb_info *sbi, u64 dir_id, u64 fnum,
			   bool dir, bool moved)
{
	struct refs_ino_node *n = refs_ino_node_of(sbi, dir_id, fnum, dir,
						   moved, true);

	return n ? n->ino : 0;
}

/**
 * refs_ino_map_free() - free the per-mount inode-number table
 * @sbi: the volume
 */
void refs_ino_map_free(struct refs_sb_info *sbi)
{
	struct refs_ino_node *n, *tmp;

	rbtree_postorder_for_each_entry_safe(n, tmp, &sbi->ino_map, rb)
		kfree(n);
	sbi->ino_map = RB_ROOT;
	sbi->ino_over = false;
}

/**
 * refs_ino_of() - the inode number of an entry (spec 008 plan "Inodes",
 *	spec 010 FR-021)
 * @sbi: the volume (its lock held, or the mount not yet visible)
 * @e: the entry
 *
 * The file ID is the entry's identity (refs_entry_id()). Directories:
 * their object ID, below 2^58 (true on every volume seen). Files: bit 63,
 * the directory ID shifted by 32 and the file number, when both fit.
 * Anything else, and every moved file (its original ID can be another
 * file's computed one, F-NS-042): bit 62 and a number from a per-mount
 * counter, kept in a table for the life of the mount, so two file IDs
 * never share an inode number (no hash: a collision would make tar or
 * rsync take two files for hard links). The virtual inodes of the stream
 * folder use bit 61 (refs_virt_ino()).
 *
 * Return: the inode number, or 0 when out of memory.
 */
u64 refs_ino_of(struct refs_sb_info *sbi, const struct refs_entry *e)
{
	struct refs_file_id id;

	refs_entry_id(e, &id);
	if (e->is_dir)
		return id.dir && id.dir < BIT_ULL(58) ? id.dir :
		       refs_ino_mapped(sbi, id.dir, 0, true, false);
	if (!id.moved && id.dir < BIT_ULL(31) && id.number < BIT_ULL(32)) {
		/* a number a 3.4 move gave elsewhere (refs_ino_rekey()) */
		struct refs_ino_node *n = sbi->ino_over ?
			refs_ino_node_of(sbi, id.dir, id.number, false, false,
					 false) : NULL;

		return n ? n->ino : BIT_ULL(63) | id.dir << 32 | id.number;
	}
	return refs_ino_mapped(sbi, id.dir, id.number, false, id.moved);
}

#ifdef REFS_FS_WRITE
/**
 * refs_ino_rekey() - a 3.4 move keeps the file's inode number (spec 038)
 * @inode: a REFS_K_REAL inode of a file
 * @e: the entry it has now (after a move, or found again later)
 *
 * On 3.4 a move to another folder or back home changes only the moved
 * flag of the file ID (F-REC-023). The inode keeps its number for the
 * mount, as refs-fuse's (037 "Stable inode numbers"): the new ID takes
 * the inode's number in the table, the old ID a new counter number (3.4
 * gives a deleted file's number again: a later file with the old ID must
 * not share it), and the inode is found by the new ID (refs_iget_test()).
 * Any other change of the ID: nothing (the next lookup after an eviction
 * numbers it from the new ID, as refs-fuse). Out of memory: nothing
 * either (the number may then change after an eviction, as before).
 *
 * Context: holds the core lock (refs_iget() runs under it, so no lookup
 * meets the inode half rekeyed); the inode stays hashed on its number.
 */
void refs_ino_rekey(struct inode *inode, const struct refs_entry *e)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	const struct refs_file_id *o = &ri->id;
	struct refs_file_id id, *nid = &id;
	struct refs_ino_node *nn, *on;
	bool computed;

	refs_entry_id(e, &id);
	if (ri->kind != REFS_K_REAL || ri->e.is_dir || nid->dir != o->dir ||
	    nid->number != o->number || nid->moved == o->moved)
		return;
	computed = o->dir < BIT_ULL(31) && o->number < BIT_ULL(32);
	nn = refs_ino_node_of(sbi, nid->dir, nid->number, false, nid->moved,
			      true);
	on = nn ? refs_ino_node_of(sbi, o->dir, o->number, false, o->moved,
				   true) : NULL;
	if (!on)
		return;
	/* an unmoved ID refs_ino_of() would compute: the table overrides */
	if (computed)
		sbi->ino_over = true;
	nn->ino = inode->i_ino;
	on->ino = BIT_ULL(62) | ++sbi->ino_next;
	ri->id = *nid;
}
#endif

/**
 * refs_entry_is_link() - a symlink or junction (F-REC-087)
 * @e: the entry
 *
 * Return: true when the record or the name reference carries their tag.
 */
bool refs_entry_is_link(const struct refs_entry *e)
{
	return refs_entry_ftype(e) == REFS_FT_LINK;
}

/*
 * What identifies an inode: the kind, the file ID (of the owner for a
 * virtual inode) and, for a stream file, the stream name
 */
struct refs_iget_key {
	struct refs_file_id id;
	u64 ino;
	u8 kind;
	const u8 *sname;
	u16 slen;
};

static int refs_iget_test(struct inode *inode, void *data)
{
	const struct refs_iget_key *k = data;
	const struct refs_inode_info *ri = REFS_I(inode);

	return ri->kind == k->kind && ri->id.dir == k->id.dir &&
	       ri->id.number == k->id.number && ri->id.moved == k->id.moved &&
	       ri->slen == k->slen &&
	       (!k->slen || !memcmp(ri->sname, k->sname, 2U * k->slen));
}

/* Called under the inode hash lock: no sleeping allocation */
static int refs_iget_set(struct inode *inode, void *data)
{
	const struct refs_iget_key *k = data;
	struct refs_inode_info *ri = REFS_I(inode);

	if (k->slen) {
		ri->sname = kmemdup(k->sname, 2U * k->slen, GFP_ATOMIC);
		if (!ri->sname)
			return -ENOMEM;
	}
	ri->kind = k->kind;
	ri->slen = k->slen;
	ri->id = k->id;
	inode->i_ino = k->ino;	/* iget5_locked() only hashes on it */
	return 0;
}

/**
 * refs_virt_ino() - the inode number of a virtual inode (spec 009, spec
 *	014 T003)
 * @kind: REFS_K_MIRROR, REFS_K_SLIST, REFS_K_SFILE, REFS_K_SNAPLIST or
 *	REFS_K_SNAPFILE
 * @owner: the entry it belongs to
 * @sname: a stream or snapshot file's name as stored, or NULL
 * @slen: its length in code units
 *
 * Bit 61, the kind in bits 58 to 60, and a hash of the rest (hash_64()
 * gives 32 bits): apart from the directories' IDs and the files' bit 63 or
 * 62 (refs_ino_of()). The kinds of 1.0 have bit 60 clear, so their numbers
 * are those of 1.0; a snapshot and a stream of one name differ in the
 * kind. The owner is its identity (refs_entry_id()); a moved owner's
 * hash is mixed once more, so it does not repeat an unmoved file's with
 * the same pair. The inode cache keys on the full key, so a collision can
 * only make two inode numbers equal.
 *
 * Return: the inode number.
 */
u64 refs_virt_ino(u8 kind, const struct refs_entry *owner, const u8 *sname,
		  u16 slen)
{
	struct refs_file_id id;
	u64 h;
	u32 i;

	refs_entry_id(owner, &id);
	h = hash_64(id.dir ^ hash_64(id.number, 64), 64);
	if (id.moved)
		h = hash_64(h ^ 0x6d6f766564ULL, 64);	/* "moved" */

	for (i = 0; i < 2U * slen; i++)
		h = (h ^ sname[i]) * 0x100000001B3ULL;
	return BIT_ULL(61) | (u64)kind << 58 | hash_64(h, 58);
}

/* The entry @e (its name copied) into @ri */
static void refs_set_entry(struct refs_inode_info *ri,
			   const struct refs_entry *e)
{
	ri->e = *e;
	if (e->name && e->name_len) {
		memcpy(ri->name16, e->name, 2 * e->name_len);
		ri->e.name = ri->name16;
	} else {
		ri->e.name = NULL;
	}
}

#ifdef REFS_FS_WRITE
/**
 * refs_kns_set_entry() - give an inode the entry it has now (spec 038)
 * @inode: a REFS_K_REAL inode
 * @e: its entry from a lookup after a commit (a rename, or another name)
 *
 * Its stream is opened again at the next use (refs_sb_info.vgen).
 * The caller holds the core lock.
 */
void refs_kns_set_entry(struct inode *inode, const struct refs_entry *e)
{
	refs_ino_rekey(inode, e);
	refs_set_entry(REFS_I(inode), e);
}
#endif

static void refs_set_times(struct inode *inode, const struct refs_record *r)
{
	struct timespec64 ts;

	refs_ft_ts(r->t.access, &ts);
	inode_set_atime_to_ts(inode, ts);
	refs_ft_ts(r->t.write, &ts);
	inode_set_mtime_to_ts(inode, ts);
	refs_ft_ts(r->t.change, &ts);
	inode_set_ctime_to_ts(inode, ts);
}

/**
 * refs_report_err() - report damage and read errors to fanotify
 *	(FAN_FS_ERROR, spec 093), as ext4 and XFS do
 * @inode: the inode concerned
 * @ret: the core's result: -EUCLEAN (damaged metadata) and -EIO (a data
 *	checksum mismatch or a device read error) are reported; refusals,
 *	missing entries and the rest are not
 *
 * The errno the caller returns does not change. The writer's failures
 * are reported in refs_kwr.c.
 */
void refs_report_err(struct inode *inode, int ret)
{
	if (ret == -EUCLEAN || ret == -EIO)
		refs_fs_error(inode->i_sb, inode, -ret, false);
}

int refs_getattr(REFS_IDMAP_CONST struct mnt_idmap *idmap,
		 const struct path *path,
		 struct kstat *stat, u32 request_mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct refs_inode_info *ri = REFS_I(inode);

	generic_fillattr(idmap, request_mask, inode, stat);
	/*
	 * Compressed (spec 090 FR-005): only once a marker walk told it, so a
	 * plain stat reads nothing more; until then the bit stays out of the
	 * mask ("not known")
	 */
	if (S_ISREG(inode->i_mode) && READ_ONCE(ri->cz_known)) {
		stat->attributes_mask |= STATX_ATTR_COMPRESSED;
		if (READ_ONCE(ri->cz))
			stat->attributes |= STATX_ATTR_COMPRESSED;
	}
	if (request_mask & STATX_BTIME) {
		refs_ft_ts(ri->e.rec.t.creation, &stat->btime);
		stat->result_mask |= STATX_BTIME;
	}
	return 0;
}

/*
 * Mount option wsl (spec 015 T004, decision 2): the owner, group and
 * permission bits WSL keeps in $LXUID, $LXGID and $LXMOD (F-FEAT-058),
 * each where present with its length; the file type stays ReFS's, and the
 * set-ID and sticky bits of a foreign disk are not taken over. Damaged EAs
 * (logged) leave the mount's values.
 */
static void refs_apply_wsl(struct refs_sb_info *sbi, struct inode *inode,
			   const struct refs_entry *e)
{
	struct refs_ea_set set;
	struct refs_ea_wsl w;
	kuid_t uid;
	kgid_t gid;

	if (refs_ea_read(sbi->ns, e, &set))
		return;
	refs_ea_wsl(&set, &w);
	refs_ea_free(&set);
	uid = make_kuid(&init_user_ns, w.uid);
	gid = make_kgid(&init_user_ns, w.gid);
	if ((w.have & REFS_WSL_UID) && uid_valid(uid))
		inode->i_uid = uid;
	if ((w.have & REFS_WSL_GID) && gid_valid(gid))
		inode->i_gid = gid;
	/* a symlink keeps 0777, as every Linux symlink */
	if ((w.have & REFS_WSL_MODE) && !S_ISLNK(inode->i_mode))
		inode->i_mode = (inode->i_mode & S_IFMT) | (w.mode & 0777);
}

/*
 * The device number of WSL's LX_CHR or LX_BLK (spec 018 FR-005): $LXDEV
 * (F-FEAT-058), always, not only with -o wsl; 0 when it is missing, does
 * not fit Linux's number (logged) or the EAs cannot be read. SB_I_NODEV
 * keeps the node from opening a device of the host.
 */
static dev_t refs_wsl_rdev(struct refs_sb_info *sbi, struct inode *inode,
			   const struct refs_entry *e)
{
	struct refs_ea_set set;
	struct refs_ea_wsl w;

	if (refs_ea_read(sbi->ns, e, &set))
		return 0;
	refs_ea_wsl(&set, &w);
	refs_ea_free(&set);
	if (refs_ea_wsl_dev_ok(&w))
		return MKDEV(w.dev_major, w.dev_minor);
	pr_warn_ratelimited("refs: %pg: inode %llu: WSL device number %s, shown as 0\n",
			    inode->i_sb->s_bdev, (unsigned long long)inode->i_ino,
			    (w.have & REFS_WSL_DEV) ? "does not fit Linux" :
			    "missing");
	return 0;
}

/* The S_IFMT of a type without data (refs_ftype_special()) */
static umode_t refs_special_fmt(enum refs_ftype ft)
{
	switch (ft) {
	case REFS_FT_FIFO:
		return S_IFIFO;
	case REFS_FT_CHR:
		return S_IFCHR;
	case REFS_FT_BLK:
		return S_IFBLK;
	default:
		return S_IFSOCK;
	}
}

/**
 * refs_iget() - the inode of an entry, from the cache or new
 * @sb: the superblock
 * @e: the entry (its record resolved)
 * @depth: directories between the entry and the root (sizes a link's
 *	target); the caller holds the volume lock
 *
 * Return: the inode, or an ERR_PTR.
 */
struct inode *refs_iget(struct super_block *sb, const struct refs_entry *e,
			u32 depth)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_iget_key k = { .ino = refs_ino_of(sbi, e),
				   .kind = REFS_K_REAL };
	const struct refs_record *r = &e->rec;
	enum refs_ftype ft = refs_entry_ftype(e);
	struct refs_inode_info *ri;
	struct inode *inode;
	char *target;
	dev_t rdev;
	int len;

	if (!k.ino)
		return ERR_PTR(-ENOMEM);
	refs_entry_id(e, &k.id);
	inode = iget5_locked(sb, k.ino, refs_iget_test, refs_iget_set, &k);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!refs_inode_is_new(inode)) {
#ifdef REFS_FS_WRITE
		/*
		 * a read-write mount: an inode whose name went away takes the
		 * name it is found by now (the writer's address, spec 038)
		 */
		if (sbi->kwr && REFS_I(inode)->kind == REFS_K_REAL &&
		    !REFS_I(inode)->wpdir)
			refs_kns_set_entry(inode, e);
#endif
		return inode;
	}
	ri = REFS_I(inode);
	refs_set_entry(ri, e);
	ri->stream = NULL;
	inode->i_uid = sbi->opts.uid;
	inode->i_gid = sbi->opts.gid;
	if (refs_ftype_symlink(ft)) {
		inode->i_mode = S_IFLNK | 0777;
		inode->i_op = &refs_symlink_iops;
		set_nlink(inode, 1);
		/* st_size: the target; unreadable, the link shows as 0 bytes
		 * and readlink reports the error (as refs-fuse)
		 */
		len = refs_link_target(inode, depth, &target);
		if (len >= 0) {
			kfree(target);
			inode->i_size = len;
		}
	} else if (e->is_dir) {
		inode->i_mode = S_IFDIR | (0777 & ~sbi->opts.dmask);
		inode->i_op = &refs_dir_iops;
		inode->i_fop = &refs_dir_fops;
		set_nlink(inode, 1);	/* unknown: find takes no shortcuts */
		ri->case_sensitive = r->flags_raw & REFS_NS_CASE_SENSITIVE;
	} else if (refs_ftype_special(ft)) {
		/*
		 * spec 018: an AF_UNIX socket or WSL's FIFO or device node, no
		 * data; a socket's open fails, a FIFO is a local pipe, a device
		 * never opens (SB_I_NODEV)
		 */
		rdev = ft == REFS_FT_CHR || ft == REFS_FT_BLK ?
		       refs_wsl_rdev(sbi, inode, e) : 0;
		init_special_inode(inode, refs_special_fmt(ft) |
				   (0666 & ~sbi->opts.fmask), rdev);
		inode->i_op = &refs_file_iops;
		set_nlink(inode, r->link_count ? r->link_count : 1);
	} else {
		inode->i_mode = S_IFREG | (0666 & ~sbi->opts.fmask);
#ifdef REFS_FS_WRITE
		/*
		 * a read-write mount shows the read-only attribute as no write
		 * bit, as refs-fuse (037 FR-014, spec 038); read-only mounts
		 * show the 1.x mode
		 */
		if (sbi->kwr && (r->attributes & 1))
			inode->i_mode &= ~0222;
#endif
		inode->i_op = &refs_file_iops;
		inode->i_fop = &refs_file_fops;
		inode->i_mapping->a_ops = &refs_aops;
#ifdef REFS_FS_WRITE
		/* reservations of dirty folios (spec 038 T018, refs_file.c) */
		mapping_set_release_always(inode->i_mapping);
#endif
		set_nlink(inode, r->link_count ? r->link_count : 1);
		inode->i_size = r->size;
		inode->i_blocks = r->alloc_size >> 9;
	}
	if (sbi->opts.wsl && !refs_entry_is_link(e))
		refs_apply_wsl(sbi, inode, e);
	refs_set_times(inode, r);
	unlock_new_inode(inode);
	return inode;
}

/**
 * refs_iget_virt() - an inode of the stream folder (spec 009, spec 014)
 * @sb: the superblock
 * @kind: one of the virtual kinds (enum refs_kind)
 * @owner: the entry it belongs to (its record resolved)
 * @odir: for a file's owner, the directory its name was found in (the
 *	owner is found there again after a commit, refs_sdir_owner()); 0
 *	for a directory owner, or to keep what a cached inode has
 * @sname: a stream or snapshot file's name as stored, or NULL
 * @slen: its length in code units
 * @ssize: a stream or snapshot file's size
 *
 * Folders follow the owner's case rules (a mirror) or exact names (a
 * stream folder); times are the owner's. The caller holds the volume lock.
 *
 * Return: the inode, or an ERR_PTR.
 */
struct inode *refs_iget_virt(struct super_block *sb, u8 kind,
			     const struct refs_entry *owner, u64 odir,
			     const u8 *sname, u16 slen, u64 ssize)
{
	struct refs_iget_key k = { .ino = refs_virt_ino(kind, owner, sname,
							slen),
				   .kind = kind, .sname = sname, .slen = slen };
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_inode_info *ri;
	struct inode *inode;

	refs_entry_id(owner, &k.id);
	inode = iget5_locked(sb, k.ino, refs_iget_test, refs_iget_set, &k);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	ri = REFS_I(inode);
	if (!refs_inode_is_new(inode)) {
		/*
		 * spec 042 FR-020: an inode of an older volume takes the
		 * owner's entry the caller found now (the same identity)
		 */
		if (ri->ogen != sbi->vgen || ri->ogone) {
			refs_set_entry(ri, owner);
			if (odir)
				ri->odir = odir;
			ri->ogen = sbi->vgen;
			ri->ogone = false;
		}
		return inode;
	}
	refs_set_entry(ri, owner);
	ri->odir = odir;
	ri->ogen = sbi->vgen;
	ri->stream = NULL;
	inode->i_uid = sbi->opts.uid;
	inode->i_gid = sbi->opts.gid;
	set_nlink(inode, 1);
	if (kind == REFS_K_SFILE || kind == REFS_K_SNAPFILE) {
		inode->i_mode = S_IFREG | (0666 & ~sbi->opts.fmask);
		inode->i_op = &refs_file_iops;
		inode->i_fop = &refs_file_fops;
		inode->i_mapping->a_ops = &refs_aops;
#ifdef REFS_FS_WRITE
		mapping_set_release_always(inode->i_mapping);
#endif
		inode->i_size = ssize;
		inode->i_blocks = (ssize + 511) >> 9;
	} else {
		inode->i_mode = S_IFDIR | (0777 & ~sbi->opts.dmask);
		inode->i_op = &refs_sdir_iops;
		inode->i_fop = &refs_sdir_fops;
		ri->case_sensitive = kind == REFS_K_SLIST ||
				     kind == REFS_K_SNAPLIST ||
				     owner->rec.flags_raw & REFS_NS_CASE_SENSITIVE;
	}
	refs_set_times(inode, &owner->rec);
	unlock_new_inode(inode);
	return inode;
}

/* ---------- names in case-insensitive directories (spec 004 FR-031) ---------- */

static u32 refs_up(const u16 *upcase, u32 c)
{
	return c < 0x10000 ? upcase[c] : c;
}

/* Is the directory @dir case-insensitive? (read under RCU: immutable) */
static bool refs_dir_ci(const struct dentry *dir)
{
	struct inode *inode = d_inode_rcu(dir);

	return inode && !REFS_I(inode)->case_sensitive;
}

static int refs_d_hash(const struct dentry *dir, struct qstr *str)
{
	const u16 *upcase = REFS_SB(dir->d_sb)->upcase;
	unsigned long hash;
	size_t pos = 0;
	u32 c;

	if (!refs_dir_ci(dir))
		return 0;	/* the default hash of the exact name */
	hash = init_name_hash(dir);
	while (refs_display_next(str->name, str->len, &pos, &c))
		hash = partial_name_hash(refs_up(upcase, c), hash);
	str->hash = end_name_hash(hash);
	return 0;
}

/**
 * refs_display_eq() - two display-form names equal as the dcache sees them
 * @upcase: the volume's upcase table
 * @ci: the directory is case-insensitive
 * @a: first name
 * @alen: its length in bytes
 * @b: second name
 * @blen: its length in bytes
 *
 * Return: true when equal (the rule of refs_d_compare()).
 */
bool refs_display_eq(const u16 *upcase, bool ci, const char *a, size_t alen,
		     const char *b, size_t blen)
{
	size_t i = 0, j = 0;
	u32 ca, cb;
	bool ma, mb;

	if (!ci)
		return alen == blen && !memcmp(a, b, alen);
	for (;;) {
		ma = refs_display_next(a, alen, &i, &ca);
		mb = refs_display_next(b, blen, &j, &cb);
		if (!ma || !mb)
			return ma == mb;
		if (refs_up(upcase, ca) != refs_up(upcase, cb))
			return false;
	}
}

static int refs_d_compare(const struct dentry *dentry, unsigned int len,
			  const char *str, const struct qstr *name)
{
	const struct dentry *dir = READ_ONCE(dentry->d_parent);
	const u16 *upcase = REFS_SB(dentry->d_sb)->upcase;

	return !refs_display_eq(upcase, refs_dir_ci(dir), str, len,
				name->name, name->len);
}

#ifdef REFS_FS_WRITE
/*
 * A name about to be made or renamed over, cached in another case: rename
 * and create get the dentry, not the name the caller gave, and would use the
 * cached spelling. Looked up again, the dentry has the caller's, so a new
 * name is stored as given and a rename over a stored name that differs in
 * case gets the core's answer whatever is cached. Kept: a mount point (it
 * would be detached), a folder with cached entries (one can be a mount
 * point; a rename over it is refused in any case) and an open file (its
 * dentry follows a later rename; a rename over it is -EBUSY in any case).
 */
static int refs_d_same_case(const struct qstr *name, struct dentry *dentry,
			    unsigned int flags)
{
	struct inode *inode;
	bool same;

	if (!(flags & (LOOKUP_CREATE | LOOKUP_RENAME_TARGET)))
		return 1;
	if (flags & LOOKUP_RCU)
		return -ECHILD;
	inode = d_inode(dentry);
	if (inode &&
	    (!(flags & LOOKUP_RENAME_TARGET) ||
	     (S_ISDIR(inode->i_mode) && !simple_empty(dentry)) ||
	     d_mountpoint(dentry) || atomic_read(&REFS_I(inode)->nopen)))
		return 1;
	spin_lock(&dentry->d_lock);	/* d_name can change without it */
	same = dentry->d_name.len == name->len &&
	       !memcmp(dentry->d_name.name, name->name, name->len);
	spin_unlock(&dentry->d_lock);
	return same;
}

/*
 * Spec 042 FR-020: a name of the stream folder is looked up again after a
 * commit (refs_sdir_revalidate()); the writer keeps the other names right
 * itself (rename, unlink and create change them in the dcache)
 */
static int refs_d_revalidate(struct inode *dir, const struct qstr *name,
			     struct dentry *dentry, unsigned int flags)
{
	if (REFS_I(dir)->kind == REFS_K_REAL)
		return refs_d_same_case(name, dentry, flags);
	return refs_sdir_revalidate(dir, dentry, flags);
}
#endif

const struct dentry_operations refs_dentry_ops = {
#ifdef REFS_FS_WRITE
	.d_revalidate = refs_d_revalidate,
#endif
	.d_hash = refs_d_hash,
	.d_compare = refs_d_compare,
};
