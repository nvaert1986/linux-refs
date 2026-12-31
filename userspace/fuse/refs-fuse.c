// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-fuse - read-only FUSE driver for ReFS volumes (spec 007), with the
 * Linux mapping of spec 009: named streams in the folder .refs-streams and
 * as user.* xattrs, the Windows attribute xattrs, raw reparse data.
 *
 * Usage: refs-fuse [-f] [-d] [-s] [-o OPTIONS] IMAGE MOUNTPOINT
 *
 * libfuse 3.10 or later, low-level (inode-based) API. One inode per file
 * ID (every name of a hard-linked file has the same inode, F-NS-019), one
 * lock around every core call (clarification 4). The image is opened
 * read-only and the mount is read-only (Principle I). The inode numbers
 * (st_ino) are those of the kernel driver, from the file ID (sino_of()).
 */
#define FUSE_USE_VERSION 310

#include <errno.h>
#include <fuse_lowlevel.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/statvfs.h>
#include <syslog.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "refs_copy.h"
#include "refs_le.h"
#include "refs_map.h"
#include "refs_ns.h"
#include "refs_ea.h"
#include "refs_reparse.h"
#include "refs_wrp.h"
#include "refs_stream.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_utf.h"
#include "refs_volume.h"
#include "refs_volinfo.h"
#include "refs_replay.h"
#include "refs_wea.h"
#include "refs_wgate.h"
#include "refs_wpolicy_feat.h"
#include "refs_wver.h"
#include "refs-fuse-wr.h"

#define NAME_BYTES	(3 * 2 * REFS_NS_NAME_MAX + 8)
#define HASH_SIZE	65536
#define TIMEOUT		86400.0		/* the volume never changes */
/* rw (spec 037 FR-016): attributes are kept short, the core is the writer */
#define ATTR_TIMEOUT	(fs.rw ? 1.0 : TIMEOUT)
/*
 * rw: the kernel asks for a name again at each use. It caches one entry per
 * spelling, and an unlink or a rename reaches only the spelling it was called
 * with: "file.txt" stayed after "rm FILE.TXT", and could then not be made
 * again. fuse_lowlevel_notify_inval_entry() is no way out: it waits for the
 * folder's lock, which the kernel holds until the reply, so the old name would
 * live on for a moment after it. A name of the stream folder also names the
 * owner that has it now, and changes without a FUSE rename (spec 042 FR-020).
 */
#define ENTRY_TIMEOUT	(fs.rw ? 0 : TIMEOUT)
#define FILETIME_UNIX	116444736000000000ULL
#define FUSE_ATTR_RO	0x1	/* the read-only attribute (F-WR-063) */
#define FWR_ATTR_INTEGRITY	0x8000	/* integrity streams (F-WR-075) */

/*
 * Node kinds: the volume's own entries, and the stream folder of spec 009
 * (clarifications 1, 2, 5): the mirror of a directory, the folder of one
 * entry's streams (a file's folder, or a directory's ":" folder), and a
 * stream file; for files with stream snapshots (spec 014) the ":snapshots"
 * folder in the stream folder and one file per snapshot
 */
enum node_kind { NK_REAL, NK_MIRROR, NK_SLIST, NK_SFILE, NK_SNAPLIST,
		 NK_SNAPFILE };

/* One inode: a file or directory of the volume, or of the stream folder */
struct node {
	fuse_ino_t ino;		/* the FUSE node ID: a counter */
	u64 sino;		/* st_ino: from the identity (sino_of()) */
	u8 kind;		/* enum node_kind */
	u64 dir_id;		/* the identity (refs_entry_id()); of the */
	u64 file_number;	/* owner when the node is virtual */
	bool moved;
	u8 *sname;		/* NK_SFILE, NK_SNAPFILE: the name as stored */
	u16 slen;		/* its length in code units */
	u64 ssize;		/* NK_SFILE, NK_SNAPFILE: the size */
	u32 h;			/* its by_id chain */
	u32 level;		/* path components below the root */
	fuse_ino_t parent;	/* the first parent it was found in */
	u64 nlookup;		/* the kernel's lookup count */
	u32 open;		/* open directory and file handles */
	u32 link_len;		/* symlinks: the target's length in bytes */
	int wsl_read;		/* -o wsl: @wsl filled (spec 015 T004) */
	struct refs_ea_wsl wsl;	/* WSL's owner, group and mode */
	struct refs_entry e;	/* the entry, name copied */
	u8 name16[2 * REFS_NS_NAME_MAX];
	/* rw: the directory holding the name (e.name); of a virtual node: its owner's name */
	u64 pdir;
	bool wdirty;		/* rw: changed in the open transaction */
	bool stale;		/* rw: @e is older than the last commit */
	/* rw: its name was deleted; a virtual node: its owner is not found */
	bool gone;
	bool pending;		/* rw: unlinked while open (FR-013) */
	u64 alt_pdir;		/* rw: a second name of a linked file */
	u16 alt_len;		/* (its length; 0: none) */
	u8 *alt_name;
	struct node *next_id;	/* hash chains */
	struct node *next_ino;
};

/* An inode number not computed from the identity, kept for the mount */
struct sino_ent {
	u8 kind;		/* enum node_kind */
	bool dir;		/* a directory: part of the key, as the kernel */
	bool moved;
	u16 slen;
	u64 dir_id, number;
	u8 *sname;
	u64 sino;
	struct sino_ent *next;
};

/* What the options set */
struct options {
	unsigned int uid, gid, umask, fmask, dmask;
	int have_fmask, have_dmask;
	int force_version;
	int nocsum;
	int wsl;
	unsigned int cache_mb;
	int have_cache_mb;
	char *streams;
	char *streamdir;
	char *driveletter;
	char *offset;
	unsigned int partition;
	char *parent;
	int raw;
	char *checkpoint;
	int replay;		/* R1 (spec 041 FR-004) */
	char *unverified;	/* unverified=replay (spec 041 FR-007) */
	int rw;
	int ro;			/* -o ro: also passed on to libfuse */
	int experimental_write;	/* the 2.1 opt-in, an alias of rw (spec 042) */
	unsigned int commit_s;	/* commit= (spec 037 FR-008) */
	int have_commit;
	char *pfx;		/* -o pfx=FILE (spec 017 T007) */
	char *pfx_pass_file;
	int allow_other;	/* allow_other or allow_root was given */
	char *copy[REFS_COPIES_MAX + 1];	/* copy= (spec 056 FR-026) */
	unsigned int ncopy;	/* copy= given, also past the room */
};

static struct {
	pthread_mutex_t lock;	/* around the core and the node table */
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct options o;
	struct refs_tool_efs efs;	/* -o pfx= */
	struct refs_copies copies;	/* views of a mirror's copies (056) */
	pthread_mutex_t copies_lock;
	u16 drive;
	enum refs_map_mode mode;	/* streams= */
	const char *sdir;		/* the stream folder's name */
	bool sdir_shown;		/* folder mode and no real entry of that name */
	struct node *by_id[HASH_SIZE];
	struct node *by_ino[HASH_SIZE];
	fuse_ino_t next_ino;
	struct sino_ent *sinos[HASH_SIZE];	/* kept until the unmount */
	u64 sino_next;
	u32 cluster_size;
	bool rw;		/* the mount writes (spec 037) */
	struct refs_wsess w;		/* its writer; fs.lock is the writer lock */
	struct fileh *files;	/* rw: open file handles (stream reopen) */
	u32 nopen;		/* rw: open real files (FR-013) */
	u32 nwopen;		/* rw: of them, opened for writing */
	bool list_all;		/* rw: every listing commits first */
	pthread_t committer;	/* rw: the commit= timer (FR-008) */
	pthread_cond_t wake;
	bool stop;
	bool started;
} fs = { .lock = PTHREAD_MUTEX_INITIALIZER, .wake = PTHREAD_COND_INITIALIZER };

/* ---------- node table (callers hold fs.lock) ---------- */

static u32 hash_id(u8 kind, const struct refs_file_id *id, const u8 *sname,
		   u16 slen)
{
	u64 h = (id->dir ^ (u64)kind << 56 ^ (u64)id->moved << 63) *
		0x9E3779B97F4A7C15ULL ^ id->number;
	u32 i;

	for (i = 0; i < 2U * slen; i++)
		h = (h ^ sname[i]) * 0x100000001B3ULL;
	return (h ^ h >> 29) % HASH_SIZE;
}

static struct node *node_by_ino(fuse_ino_t ino)
{
	struct node *n;

	for (n = fs.by_ino[ino % HASH_SIZE]; n; n = n->next_ino)
		if (n->ino == ino)
			return n;
	return NULL;
}

static struct node *node_find(u8 kind, const struct refs_file_id *id,
			      const u8 *sname, u16 slen)
{
	struct node *n;

	for (n = fs.by_id[hash_id(kind, id, sname, slen)]; n; n = n->next_id)
		if (n->kind == kind && n->dir_id == id->dir &&
		    n->file_number == id->number && n->moved == id->moved &&
		    n->slen == slen &&
		    (!slen || !memcmp(n->sname, sname, 2U * slen)))
			return n;
	return NULL;
}

#define SINO_FILE	0x8000000000000000ULL	/* a file's computed number */
#define SINO_TABLE	0x4000000000000000ULL	/* an entry's number from the counter */
#define SINO_VIRT	0x2000000000000000ULL	/* a virtual node's (stream folder) */

static struct sino_ent *sino_find(u8 kind, const struct refs_file_id *id,
				  bool dir, const u8 *sname, u16 slen)
{
	struct sino_ent *s;

	for (s = fs.sinos[hash_id(kind, id, sname, slen)]; s; s = s->next)
		if (s->kind == kind && s->dir == dir &&
		    s->dir_id == id->dir && s->number == id->number &&
		    s->moved == id->moved && s->slen == slen &&
		    (!slen || !memcmp(s->sname, sname, 2U * slen)))
			return s;
	return NULL;
}

/* Keep @sino as the number of the key; 0 or -ENOMEM */
static int sino_keep(u8 kind, const struct refs_file_id *id, bool dir,
		     const u8 *sname, u16 slen, u64 sino)
{
	struct sino_ent *s = sino_find(kind, id, dir, sname, slen);
	u32 h;

	if (s) {
		s->sino = sino;
		return 0;
	}
	s = calloc(1, sizeof(*s));
	if (!s)
		return -ENOMEM;
	if (slen) {
		s->sname = malloc(2U * slen);
		if (!s->sname) {
			free(s);
			return -ENOMEM;
		}
		memcpy(s->sname, sname, 2U * slen);
	}
	s->kind = kind;
	s->dir = dir;
	s->moved = id->moved;
	s->slen = slen;
	s->dir_id = id->dir;
	s->number = id->number;
	s->sino = sino;
	h = hash_id(kind, id, sname, slen);
	s->next = fs.sinos[h];
	fs.sinos[h] = s;
	return 0;
}

/* The number a file ID gives without the table, or 0 (refs_ino_of()) */
static u64 sino_computed(const struct refs_file_id *id, bool dir)
{
	if (dir)
		return id->dir && id->dir < (1ULL << 58) ? id->dir : 0;
	if (!id->moved && id->dir < (1ULL << 31) && id->number < (1ULL << 32))
		return SINO_FILE | id->dir << 32 | id->number;
	return 0;
}

/*
 * The inode number (st_ino) of a node of kind @kind for file ID @id (of
 * the owner for a virtual node; @sname, @slen a stream's name), the same
 * for the whole mount and for every name of the file (the FUSE node ID is
 * a counter, made anew after a FORGET: as st_ino tar, rsync -H and du
 * missed hard links once the kernel had evicted an inode). As the kernel
 * driver (refs_ino_of()): a directory its object ID below 2^58, a file
 * bit 63, its directory ID shifted by 32 and its number when both fit;
 * anything else, every moved file (its original ID can be another file's
 * computed one, F-NS-042) and every virtual node a number from a counter
 * (bit 62, virtual nodes bit 61), kept in a table until the unmount. So
 * two file IDs never share a number, and the read-only and read-write
 * mounts and the kernel agree for every file that is not moved.
 *
 * Return: the number, or 0 when out of memory.
 */
static u64 sino_of(u8 kind, const struct refs_file_id *id, bool dir,
		   const u8 *sname, u16 slen)
{
	struct sino_ent *s = sino_find(kind, id, dir, sname, slen);
	u64 sino;

	if (s)
		return s->sino;
	if (kind == NK_REAL) {
		sino = sino_computed(id, dir);
		if (sino)
			return sino;
	}
	sino = (kind == NK_REAL ? SINO_TABLE : SINO_VIRT) | ++fs.sino_next;
	return sino_keep(kind, id, dir, sname, slen, sino) ? 0 : sino;
}

static bool is_link(const struct node *n);
static bool is_lxlink(const struct node *n);
static int link_target(const struct node *n, char *out, size_t size);

/*
 * The node of kind @kind for entry @e (created when new): @sname, @slen and
 * @ssize for a stream file; the lookup count is not changed. Nodes are
 * keyed by the entry's identity (refs_entry_id()): a moved file on 3.4
 * gets its own node even where its +0x58 is another file's number.
 */
static struct node *node_get_kind(u8 kind, const struct refs_entry *e,
				  const struct node *p, const u8 *sname,
				  u16 slen, u64 ssize)
{
	struct refs_file_id id;
	struct node *n;
	u32 h;

	refs_entry_id(e, &id);
	n = node_find(kind, &id, sname, slen);
	if (n)
		return n;
	n = calloc(1, sizeof(*n));
	if (!n)
		return NULL;
	n->sino = sino_of(kind, &id, kind == NK_REAL && e->is_dir, sname,
			  slen);
	if (!n->sino) {
		free(n);
		return NULL;
	}
	if (slen) {
		n->sname = malloc(2U * slen);
		if (!n->sname) {
			free(n);
			return NULL;
		}
		memcpy(n->sname, sname, 2U * slen);
	}
	n->kind = kind;
	n->slen = slen;
	n->ssize = ssize;
	n->ino = fs.next_ino++;
	n->dir_id = id.dir;
	n->file_number = id.number;
	n->moved = id.moved;
	n->level = p ? p->level + 1 : 0;
	n->parent = p ? p->ino : FUSE_ROOT_ID;
	/* below a file's stream folder: where its owner's name is */
	n->pdir = !p ? 0 : p->kind == NK_SLIST || p->kind == NK_SNAPLIST ?
		  p->pdir : p->e.dir_id;
	n->e = *e;
	if (e->name && e->name_len) {
		memcpy(n->name16, e->name, 2 * e->name_len);
		n->e.name = n->name16;
	} else {
		n->e.name = NULL;
	}
	h = hash_id(kind, &id, sname, slen);
	n->h = h;
	n->next_id = fs.by_id[h];
	fs.by_id[h] = n;
	n->next_ino = fs.by_ino[n->ino % HASH_SIZE];
	fs.by_ino[n->ino % HASH_SIZE] = n;
	if (is_link(n) || is_lxlink(n)) {	/* st_size: the target */
		char t[4096];
		int len = link_target(n, t, sizeof(t));

		n->link_len = len > 0 ? len : 0;
	}
	return n;
}

static struct node *node_get(const struct refs_entry *e, const struct node *p)
{
	return node_get_kind(NK_REAL, e, p, NULL, 0, 0);
}

static void node_set_entry(struct node *n, const struct refs_entry *e);

/*
 * A node of the stream folder for owner entry @e, which a lookup just
 * found (spec 042 FR-020): a node of the same identity left from before
 * a commit takes @e and the place of the owner's name, as the kernel's
 * refs_iget_virt() does
 */
static struct node *node_virt(u8 kind, const struct refs_entry *e,
			      const struct node *p, const u8 *sname, u16 slen,
			      u64 ssize)
{
	struct refs_file_id id;
	struct node *n;

	refs_entry_id(e, &id);
	n = node_find(kind, &id, sname, slen);
	if (!n)
		return node_get_kind(kind, e, p, sname, slen, ssize);
	if (fs.rw) {
		node_set_entry(n, e);
		n->pdir = p->kind == NK_SLIST || p->kind == NK_SNAPLIST ?
			  p->pdir : p->e.dir_id;
		if (slen)
			n->ssize = ssize;
		n->stale = false;
		n->gone = false;
	}
	return n;
}

static void node_drop(struct node *n)
{
	struct node **pp;

	if (n->ino == FUSE_ROOT_ID || n->nlookup || n->open || n->wdirty)
		return;
	for (pp = &fs.by_id[n->h]; *pp; pp = &(*pp)->next_id)
		if (*pp == n) {
			*pp = n->next_id;
			break;
		}
	for (pp = &fs.by_ino[n->ino % HASH_SIZE]; *pp; pp = &(*pp)->next_ino)
		if (*pp == n) {
			*pp = n->next_ino;
			break;
		}
	free(n->sname);
	free(n->alt_name);
	free(n);
}

struct fileh;
/* The operation running (FR-018 log lines) */
static const char *wr_what = "an operation";
static void wr_sync(struct node *n);
static void wr_attr(struct node *n);
static void wr_ctx(struct refs_wns_ctx *c, struct fileh *h);
static int wr_view(u64 dir, const u8 *n16, u16 units, struct refs_entry *e,
		   u8 *stored, bool *changed);
static int wr_commit(void);
static void test_hooks_commit(void);
static void test_hooks_lookup(unsigned long k);
static void node_refresh(struct node *n);
static void wr_list_add(struct fileh *h);
static void wr_list_del(struct fileh *h);
static void wr_release(struct fileh *h);
static int wr_setsize(struct node *n, struct fileh *h, u64 size, u64 now);
static int wr_stream_change(struct node *n, const char *data, size_t len,
			    u64 off, bool resize);
static int wr_hopen(struct fileh *h);
static int wr_pre(void);
static int wr_ro(const struct node *n);
static int wr_ro_del(const struct node *n);
static bool touched_has(u64 dir, const u8 *n16, u16 units);
static void node_readdress(struct node *n, const struct refs_entry *e,
			   const struct node *p);
static bool same_name(u64 a, const u8 *an, u16 al, u64 b, const u8 *bn,
		      u16 bl);
static void node_set_alt(struct node *n, u64 pdir, const u8 *n16,
			 u16 units);

/* ---------- attributes ---------- */

static u32 tag_of(const struct refs_entry *e)
{
	return refs_entry_tag(e);
}

static bool entry_is_link(const struct refs_entry *e)
{
	return refs_entry_ftype(e) == REFS_FT_LINK;
}

/*
 * Types without data (spec 018): AF_UNIX sockets (F-REC-088) and WSL's
 * FIFOs and device nodes (FR-001, F-FEAT-058)
 */
static bool is_special(const struct node *n)
{
	return n->kind == NK_REAL && refs_ftype_special(refs_entry_ftype(&n->e));
}

/* WSL's LX_SYMLINK: a Linux symlink with a UTF-8 target (FR-001) */
static bool is_lxlink(const struct node *n)
{
	return n->kind == NK_REAL && refs_entry_ftype(&n->e) == REFS_FT_LXLINK;
}

/* Symlinks and junctions are Linux symlinks (FR-013, F-REC-087) */
static bool is_link(const struct node *n)
{
	return n->kind == NK_REAL && entry_is_link(&n->e);
}

/* A directory of the tree: a real one, or a folder of the stream folder */
static bool is_dir(const struct node *n)
{
	return n->kind == NK_MIRROR || n->kind == NK_SLIST ||
	       n->kind == NK_SNAPLIST ||
	       (n->kind == NK_REAL && n->e.is_dir && !is_link(n));
}

static void ft_ts(u64 ft, struct timespec *ts)
{
	/* floor division without negation: no overflow at all (review F1) */
	s64 t = (s64)(ft - FILETIME_UNIX), s = t / 10000000, r = t % 10000000;

	if (r < 0) {
		s--;
		r += 10000000;
	}
	ts->tv_sec = s;
	ts->tv_nsec = r * 100;
}

/*
 * -o wsl (spec 015 T004, decision 2): the owner, group and permission bits
 * WSL keeps in $LXUID, $LXGID and $LXMOD, read once per node; the file
 * type stays ReFS's, set-ID and sticky bits are not taken over, damaged
 * EAs (logged) leave the options' values
 */
static void node_wsl_load(struct node *n)
{
	struct refs_ea_set set;

	if (!n->wsl_read) {
		n->wsl_read = 1;
		if (!refs_ea_read(fs.ns, &n->e, &set)) {
			refs_ea_wsl(&set, &n->wsl);
			refs_ea_free(&set);
		}
	}
}

static void node_wsl(struct node *n, struct stat *st)
{
	node_wsl_load(n);
	if (n->wsl.have & REFS_WSL_UID)
		st->st_uid = n->wsl.uid;
	if (n->wsl.have & REFS_WSL_GID)
		st->st_gid = n->wsl.gid;
	/* a symlink keeps 0777, as every Linux symlink */
	if ((n->wsl.have & REFS_WSL_MODE) && !S_ISLNK(st->st_mode))
		st->st_mode = (st->st_mode & S_IFMT) | (n->wsl.mode & 0777);
}

/*
 * A special type's st_mode and st_rdev (spec 018): a device node's
 * numbers from $LXDEV (F-FEAT-058), always, not only with -o wsl; 0 when
 * missing or too large for Linux (logged once per node); -o nodev keeps
 * it from opening a device of the host (FR-005)
 */
static void node_special(struct node *n, struct stat *st)
{
	enum refs_ftype ft = refs_entry_ftype(&n->e);

	st->st_mode = (ft == REFS_FT_FIFO ? S_IFIFO :
		       ft == REFS_FT_CHR ? S_IFCHR :
		       ft == REFS_FT_BLK ? S_IFBLK : S_IFSOCK) |
		      (0666 & ~fs.o.fmask);
	if (ft != REFS_FT_CHR && ft != REFS_FT_BLK)
		return;
	if (!n->wsl_read) {
		node_wsl_load(n);
		if (!refs_ea_wsl_dev_ok(&n->wsl))
			refs_log_ratelimited(REFS_LOG_WARN,
					     "refs-fuse: inode %llu: WSL device number %s, shown as 0",
					     (unsigned long long)n->sino,
					     (n->wsl.have & REFS_WSL_DEV) ?
					     "does not fit Linux" : "missing");
	}
	if (refs_ea_wsl_dev_ok(&n->wsl))
		st->st_rdev = makedev(n->wsl.dev_major, n->wsl.dev_minor);
}

/* stat of a node (FR-012); owner and modes from the options (FR-002) */
static void node_stat(struct node *n, struct stat *st)
{
	const struct refs_record *r = &n->e.rec;

	memset(st, 0, sizeof(*st));
	st->st_ino = n->sino;
	st->st_uid = fs.o.uid;
	st->st_gid = fs.o.gid;
	st->st_blksize = fs.cluster_size;
	/* stream and snapshot files: times of the owner (spec 009, 014) */
	if (n->kind == NK_SFILE || n->kind == NK_SNAPFILE) {
		st->st_mode = S_IFREG | (0666 & ~fs.o.fmask);
		st->st_nlink = 1;
		st->st_size = n->ssize;
		st->st_blocks = (n->ssize + 511) / 512;
	} else if (n->kind != NK_REAL) {
		st->st_mode = S_IFDIR | (0777 & ~fs.o.dmask);
		st->st_nlink = 1;
	} else if (is_link(n) || is_lxlink(n)) {
		st->st_mode = S_IFLNK | 0777;
		st->st_nlink = 1;
		st->st_size = n->link_len;
	} else if (n->e.is_dir) {
		st->st_mode = S_IFDIR | (0777 & ~fs.o.dmask);
		st->st_nlink = 1;	/* unknown: find takes no shortcuts */
	} else if (is_special(n)) {
		node_special(n, st);
		st->st_nlink = r->link_count ? r->link_count : 1;
	} else {
		st->st_mode = S_IFREG | (0666 & ~fs.o.fmask);
		st->st_nlink = r->link_count ? r->link_count : 1;
		st->st_size = r->size;
		st->st_blocks = r->alloc_size / 512;
		/* the read-only attribute: no write bit (037 FR-014, T022) */
		if (r->attributes & FUSE_ATTR_RO)
			st->st_mode &= ~0222;
	}
	if (fs.o.wsl && n->kind == NK_REAL && !is_link(n))
		node_wsl(n, st);
	ft_ts(r->t.access, &st->st_atim);
	ft_ts(r->t.write, &st->st_mtim);
	ft_ts(r->t.change, &st->st_ctim);
}

/*
 * A core error (negative errno) as the positive errno fuse_reply_err()
 * takes: damage (-EUCLEAN) and anything unexpected become EIO
 */
static int fuse_err(int ret)
{
	int pos = -ret;

	switch (ret) {
	case -ENOENT:
	case -ENOTDIR:
	case -EISDIR:
	case -EOPNOTSUPP:
	case -ENOMEM:
	case -ENAMETOOLONG:
	case -EIO:
	case -EACCES:	/* an EFS key that does not match (spec 017) */
	case -ENXIO:	/* opening a socket (spec 018) */
	/* the writer's refusals (spec 037 FR-018) */
	case -EEXIST:
	case -EBUSY:
	case -ENOTEMPTY:
	case -EPERM:
	case -EINVAL:
	case -ENOSPC:
	case -EFBIG:
	case -E2BIG:
	case -ENODATA:
	case -EROFS:
	case -EMLINK:
	case -EXDEV:
		break;
	default:
		pos = EIO;
	}
	return pos;
}

/* ---------- the stream folder (spec 009; callers hold fs.lock) ---------- */

/* Does @e have a stream Linux shows? A stream layer error counts as none */
static bool has_streams(const struct refs_entry *e)
{
	bool has = false;

	return !refs_map_has_streams(fs.ns, e, &has) && has;
}

static int found_snap(void *ctx, const struct refs_map_stream *ms)
{
	(void)ms;
	*(bool *)ctx = true;
	return REFS_ITER_STOP;
}

/* Does a file have a snapshot Linux shows (spec 014)? An error: none */
static bool has_snapshots(const struct refs_entry *e)
{
	bool has = false;

	if (e->is_dir)
		return false;
	return !refs_map_snapshots(fs.ns, e, found_snap, &has) && has;
}

struct sfind {
	const char *name;
	size_t len;
	u8 name16[2 * REFS_NS_NAME_MAX];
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

/*
 * The stream (or with @snap the snapshot) of @e that Linux shows as @name:
 * 0, -ENOENT or an error
 */
static int find_stream(const struct refs_entry *e, const char *name,
		       bool snap, struct sfind *f)
{
	int ret;

	f->name = name;
	f->len = strlen(name);
	f->found = false;
	ret = snap ? refs_map_snapshots(fs.ns, e, sfind_one, f) :
		     refs_map_streams(fs.ns, e, sfind_one, f);
	if (ret == REFS_ITER_STOP)
		ret = 0;
	return ret ? ret : f->found ? 0 : -ENOENT;
}

/* ---------- operations ---------- */

static void op_init(void *userdata, struct fuse_conn_info *conn)
{
	(void)userdata;
	/* O_TRUNC comes with OPEN, which honours it (fh_trunc()) */
	if (conn->capable & FUSE_CAP_ATOMIC_O_TRUNC)
		conn->want |= FUSE_CAP_ATOMIC_O_TRUNC;
}

static void reply_entry(fuse_req_t req, struct node *n)
{
	struct fuse_entry_param ep = {
		.ino = n->ino,
		.attr_timeout = ATTR_TIMEOUT,
		.entry_timeout = ENTRY_TIMEOUT,
	};

	node_stat(n, &ep.attr);
	n->nlookup++;
	fuse_reply_entry(req, &ep);
}

static void op_lookup(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	static u8 name16[2 * REFS_NS_NAME_MAX], stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	struct node *p, *n;
	bool viewed = false, changed = false;
	size_t units;
	int ret;

	pthread_mutex_lock(&fs.lock);
	p = node_by_ino(parent);
	if (p && fs.rw)
		wr_sync(p->kind == NK_REAL ? NULL : p);
	if (p && p->stale)
		node_refresh(p);
	if (!p || !is_dir(p) || (p->kind != NK_REAL && p->gone)) {
		ret = p && !is_dir(p) ? ENOTDIR : ENOENT;
		goto err;
	}
	/* a stream of the owner, its ":snapshots" folder, a snapshot */
	if (p->kind == NK_SLIST || p->kind == NK_SNAPLIST) {
		static struct sfind f;
		bool snap = p->kind == NK_SNAPLIST;

		if (!snap && !strcmp(name, REFS_MAP_SNAPDIR)) {
			if (!has_snapshots(&p->e)) {
				ret = ENOENT;
				goto err;
			}
			n = node_virt(NK_SNAPLIST, &p->e, p, NULL, 0, 0);
			goto found;
		}
		ret = find_stream(&p->e, name, snap, &f);
		if (ret) {
			ret = fuse_err(ret);
			goto err;
		}
		n = node_virt(snap ? NK_SNAPFILE : NK_SFILE, &p->e, p,
			      f.name16, f.units, f.size);
		goto found;
	}
	if (p->kind == NK_MIRROR && !strcmp(name, REFS_MAP_OWN)) {
		if (!has_streams(&p->e)) {
			ret = ENOENT;
			goto err;
		}
		n = node_virt(NK_SLIST, &p->e, p, NULL, 0, 0);
		goto found;
	}
	if (p->ino == FUSE_ROOT_ID && fs.sdir_shown && !strcmp(name, fs.sdir)) {
		n = node_get_kind(NK_MIRROR, &p->e, p, NULL, 0, 0);
		goto found;
	}
	if (refs_display_to_utf16(name, strlen(name), name16, REFS_NS_NAME_MAX,
				  &units) || !units) {
		ret = ENOENT;	/* no stored name is spelt like this */
		goto err;
	}
	if (fs.rw) {	/* the open transaction (spec 037 FR-006, FR-013) */
		/*
		 * a name it touched: the transaction's view of a folder of
		 * the volume (no commit); a hard-link name, or the stream
		 * folder's view, commits first
		 */
		if (touched_has(p->e.dir_id, name16, units)) {
			ret = p->kind == NK_REAL ?
			      wr_view(p->e.dir_id, name16, units, &e, stored,
				      &changed) : -EAGAIN;
			if (ret == -EAGAIN)
				wr_commit();
			else
				viewed = true;
		}
		if (refs_wpend_lookup(&fs.w.pend, fs.ns->upcase, false,
				      p->e.dir_id, name16, units)) {
			ret = ENOENT;
			goto err;
		}
	}
	if (!viewed)
		ret = refs_ns_lookup(fs.ns, p->e.dir_id, name16, units, &e,
				     stored);
	if (ret) {
		ret = fuse_err(ret);
		goto err;
	}
	if (e.rec_err) {
		ret = fuse_err(e.rec_err);
		goto err;
	}
	if (p->kind == NK_MIRROR) {	/* subfolders, files with streams */
		if (e.is_dir && !entry_is_link(&e)) {
			n = node_virt(NK_MIRROR, &e, p, NULL, 0, 0);
		} else if (has_streams(&e)) {
			n = node_virt(NK_SLIST, &e, p, NULL, 0, 0);
		} else {
			ret = ENOENT;
			goto err;
		}
	} else {
		n = node_get(&e, p);
		if (n && fs.rw)
			node_readdress(n, &e, p);
		/* an entry newer than the commit: reads commit first */
		if (n && changed)
			n->wdirty = true;
	}
found:
	if (!n) {
		ret = ENOMEM;
		goto err;
	}
	if (fs.rw) {
		wr_attr(n);
		n->gone = false;
	}
	reply_entry(req, n);
	pthread_mutex_unlock(&fs.lock);
	test_hooks_lookup(1);
	return;
err:
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, ret);
}

static void forget_one(fuse_ino_t ino, uint64_t nlookup)
{
	struct node *n = node_by_ino(ino);

	if (!n)
		return;
	n->nlookup = nlookup < n->nlookup ? n->nlookup - nlookup : 0;
	node_drop(n);
}

static void op_forget(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup)
{
	pthread_mutex_lock(&fs.lock);
	forget_one(ino, nlookup);
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_none(req);
}

static void op_forget_multi(fuse_req_t req, size_t count,
			    struct fuse_forget_data *forgets)
{
	size_t i;

	pthread_mutex_lock(&fs.lock);
	for (i = 0; i < count; i++)
		forget_one(forgets[i].ino, forgets[i].nlookup);
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_none(req);
}

static void op_getattr(fuse_req_t req, fuse_ino_t ino,
		       struct fuse_file_info *fi)
{
	struct node *n;
	struct stat st;

	(void)fi;
	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	wr_attr(n);
	if (n)
		node_stat(n, &st);
	pthread_mutex_unlock(&fs.lock);
	if (n)
		fuse_reply_attr(req, &st, ATTR_TIMEOUT);
	else
		fuse_reply_err(req, ENOENT);
}

#if FUSE_MAJOR_VERSION == 3 && FUSE_MINOR_VERSION >= 18
/* statx: the creation time as the birth time (FR-012; libfuse 3.18+) */
static void op_statx(fuse_req_t req, fuse_ino_t ino, int flags, int mask,
		     struct fuse_file_info *fi)
{
	struct statx sx = {};
	struct timespec bt;
	struct node *n;
	struct stat st;

	(void)flags;
	(void)mask;
	(void)fi;
	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	wr_attr(n);
	if (n) {
		node_stat(n, &st);
		ft_ts(n->e.rec.t.creation, &bt);
	}
	pthread_mutex_unlock(&fs.lock);
	if (!n) {
		fuse_reply_err(req, ENOENT);
		return;
	}
	sx.stx_mask = STATX_BASIC_STATS | STATX_BTIME;
	sx.stx_blksize = st.st_blksize;
	sx.stx_nlink = st.st_nlink;
	sx.stx_uid = st.st_uid;
	sx.stx_gid = st.st_gid;
	sx.stx_mode = st.st_mode;
	sx.stx_ino = st.st_ino;
	sx.stx_size = st.st_size;
	sx.stx_blocks = st.st_blocks;
	sx.stx_atime.tv_sec = st.st_atim.tv_sec;
	sx.stx_atime.tv_nsec = st.st_atim.tv_nsec;
	sx.stx_mtime.tv_sec = st.st_mtim.tv_sec;
	sx.stx_mtime.tv_nsec = st.st_mtim.tv_nsec;
	sx.stx_ctime.tv_sec = st.st_ctim.tv_sec;
	sx.stx_ctime.tv_nsec = st.st_ctim.tv_nsec;
	sx.stx_btime.tv_sec = bt.tv_sec;
	sx.stx_btime.tv_nsec = bt.tv_nsec;
	fuse_reply_statx(req, 0, &sx, ATTR_TIMEOUT);
}
#endif

/* ---------- directories ---------- */

/*
 * One entry of a listing. The names are allocated at their own size: with
 * fixed buffers an entry took 2,720 bytes, a million-entry directory 2.7 GB
 * per open handle (review finding 6).
 */
struct dent {
	u8 kind;			/* of the node it becomes */
	struct refs_entry e;		/* the entry, or the owner (virtual) */
	u8 *name16;			/* e's stored name, e.name_len units */
	char *name;			/* the display name */
	u8 *sname16;			/* NK_SFILE, NK_SNAPFILE: slen units */
	u16 slen;
	u64 ssize;
};

struct dirlist {
	struct dent *d;
	size_t n, max;
	fuse_ino_t self;
	u64 self_sino, parent_sino;	/* the d_ino of "." and ".." */
	u64 hide_dir;		/* rw: pending deletes of this directory */
	bool hide;
};

/* A stored name that cannot be a Linux name: '/' or NUL in it, or a dot name */
static bool linux_name_ok(const struct refs_entry *e, const char *disp)
{
	u16 i;

	for (i = 0; i < e->name_len; i++) {
		u16 u = refs_le16(e->name + 2 * i);

		if (!u || u == '/')
			return false;
	}
	return e->name_len && strcmp(disp, ".") && strcmp(disp, "..");
}

static void dent_free(struct dent *d)
{
	free(d->name16);
	free(d->name);
	free(d->sname16);
	d->name16 = NULL;
	d->name = NULL;
	d->sname16 = NULL;
}

/* Free a listing's entries and their names */
static void dirlist_free(struct dirlist *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		dent_free(&l->d[i]);
	free(l->d);
	l->d = NULL;
	l->n = 0;
	l->max = 0;
}

/* Copies of @n16 (@units UTF-16 units) and @name (@len bytes) into @d */
static int dent_names(struct dent *d, const u8 *n16, size_t units,
		      const char *name, size_t len)
{
	d->name16 = malloc(units ? 2 * units : 1);
	d->name = malloc(len + 1);
	if (!d->name16 || !d->name) {
		dent_free(d);
		return -ENOMEM;
	}
	if (units)
		memcpy(d->name16, n16, 2 * units);
	memcpy(d->name, name, len);
	d->name[len] = 0;
	return 0;
}

/* Room for one more entry in @l (not counted yet), or NULL */
static struct dent *dent_next(struct dirlist *l)
{
	if (l->n == l->max) {
		size_t m = l->max ? 2 * l->max : 32;
		struct dent *p = realloc(l->d, m * sizeof(*p));

		if (!p)
			return NULL;
		l->d = p;
		l->max = m;
	}
	memset(&l->d[l->n], 0, sizeof(l->d[l->n]));
	return &l->d[l->n];
}

/* Add a virtual entry for @owner (the name copied) named @name */
static struct dent *dent_virtual(struct dirlist *l, u8 kind,
				 const struct refs_entry *owner,
				 const char *name, size_t len)
{
	struct dent *d = dent_next(l);

	if (!d)
		return NULL;
	d->kind = kind;
	d->e = *owner;
	if (dent_names(d, owner->name, owner->name ? owner->name_len : 0,
		       name, len))
		return NULL;
	d->e.name = NULL;	/* set after the listing */
	l->n++;
	return d;
}

static int collect(void *ctx, const struct refs_entry *e)
{
	struct dirlist *l = ctx;
	struct dent *d = dent_next(l);

	if (!d)
		return -ENOMEM;
	char disp[NAME_BYTES];
	size_t len;

	if (l->hide && refs_wpend_lookup(&fs.w.pend, fs.ns->upcase, false,
					 l->hide_dir, e->name, e->name_len))
		return 0;	/* unlinked while open (spec 037 FR-013) */
	d->kind = NK_REAL;
	d->e = *e;
	d->e.name = NULL;	/* set after the listing */
	len = refs_utf16_to_display(e->name, e->name_len, disp, sizeof(disp));
	if (len >= sizeof(disp))
		len = sizeof(disp) - 1;
	if (!linux_name_ok(e, disp)) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "a name that cannot be a Linux name (\"%s\") is not shown",
				     refs_tool_text(disp));
		return 0;
	}
	if (dent_names(d, e->name, e->name_len, disp, len))
		return -ENOMEM;
	l->n++;
	return 0;
}

struct scoll {
	struct dirlist *l;
	const struct refs_entry *owner;
};

/* One stream or snapshot of the owner as a file of its folder */
static int collect_stream(void *ctx, const struct refs_map_stream *ms)
{
	struct scoll *sc = ctx;
	struct dent *d;

	if (ms->se->name_len > REFS_NS_NAME_MAX || ms->len >= NAME_BYTES)
		return 0;
	d = dent_virtual(sc->l, ms->se->snapshot ? NK_SNAPFILE : NK_SFILE,
			 sc->owner, ms->name, ms->len);
	if (!d)
		return -ENOMEM;
	d->sname16 = malloc(ms->se->name_len ? 2U * ms->se->name_len : 1);
	if (!d->sname16)
		return -ENOMEM;		/* counted: freed with the listing */
	memcpy(d->sname16, ms->se->name, 2U * ms->se->name_len);
	d->slen = ms->se->name_len;
	d->ssize = ms->se->size;
	return 0;
}

/*
 * The mirror of directory @n (clarifications 2 and 5): its ":" folder when
 * it has streams, every subdirectory, every other entry with streams
 */
static int mirror_list(struct node *n, struct dirlist *l)
{
	struct dirlist all = {};
	size_t i;
	int ret;

	if (has_streams(&n->e) &&
	    !dent_virtual(l, NK_SLIST, &n->e, REFS_MAP_OWN, 1))
		return -ENOMEM;
	ret = refs_ns_list(fs.ns, n->e.dir_id, REFS_NS_INFO, collect, &all);
	for (i = 0; !ret && i < all.n; i++) {
		struct dent *a = &all.d[i], *d;
		u8 kind;

		a->e.name = a->name16;
		if (a->e.rec_err)
			continue;
		if (a->e.is_dir && !entry_is_link(&a->e))
			kind = NK_MIRROR;
		else if (has_streams(&a->e))
			kind = NK_SLIST;
		else
			continue;
		d = dent_next(l);
		if (!d) {
			ret = -ENOMEM;
			break;
		}
		*d = *a;		/* the names move to @l */
		a->name16 = NULL;
		a->name = NULL;
		a->sname16 = NULL;
		d->kind = kind;
		d->e.name = NULL;
		l->n++;
	}
	dirlist_free(&all);
	return ret;
}

/* The listing of directory node @n into @l */
static int list_node(struct node *n, struct dirlist *l)
{
	struct scoll sc = { l, &n->e };
	int ret;

	switch (n->kind) {
	case NK_MIRROR:
		return mirror_list(n, l);
	case NK_SLIST:		/* the streams, then ":snapshots" (spec 014) */
		ret = refs_map_streams(fs.ns, &n->e, collect_stream, &sc);
		if (ret == REFS_ITER_STOP)
			ret = 0;
		if (!ret && has_snapshots(&n->e) &&
		    !dent_virtual(l, NK_SNAPLIST, &n->e, REFS_MAP_SNAPDIR,
				  strlen(REFS_MAP_SNAPDIR)))
			ret = -ENOMEM;
		return ret;
	case NK_SNAPLIST:
		ret = refs_map_snapshots(fs.ns, &n->e, collect_stream, &sc);
		return ret == REFS_ITER_STOP ? 0 : ret;
	default:
		l->hide = fs.rw && fs.w.pend.count;
		l->hide_dir = n->e.dir_id;
		ret = refs_ns_list(fs.ns, n->e.dir_id, REFS_NS_INFO, collect, l);
		if (!ret && n->ino == FUSE_ROOT_ID && fs.sdir_shown &&
		    !dent_virtual(l, NK_MIRROR, &n->e, fs.sdir, strlen(fs.sdir)))
			ret = -ENOMEM;
		return ret;
	}
}

static struct node *dent_node(const struct dent *d, const struct node *dir)
{
	return node_get_kind(d->kind, &d->e, dir, d->slen ? d->sname16 : NULL,
			     d->slen, d->ssize);
}

static void op_opendir(fuse_req_t req, fuse_ino_t ino,
		       struct fuse_file_info *fi)
{
	struct dirlist *l = calloc(1, sizeof(*l));
	struct node *n;
	size_t i;
	int ret = ENOMEM;

	if (!l)
		goto err;
	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	/*
	 * a listing reads the last commit: a folder whose names the open
	 * transaction changed (or any, after a name went at a last close)
	 * commits first; any other folder's names are the same there
	 */
	if (n && fs.rw) {
		if (n->wdirty || n->kind != NK_REAL || fs.list_all)
			wr_commit();
		if (n->stale)
			node_refresh(n);
	}
	if (!n || !is_dir(n) || (n->kind != NK_REAL && n->gone)) {
		ret = n && !is_dir(n) ? ENOTDIR : ENOENT;
	} else {
		ret = list_node(n, l);
		ret = ret ? fuse_err(ret) : 0;
		if (!ret) {
			struct node *pn = node_by_ino(n->parent);

			l->self = n->ino;
			l->self_sino = n->sino;
			l->parent_sino = pn ? pn->sino : n->sino;
			n->open++;
		}
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		goto err;
	for (i = 0; i < l->n; i++)
		l->d[i].e.name = l->d[i].name16;
	fi->fh = (uintptr_t)l;
	fi->keep_cache = !fs.rw;
	fi->cache_readdir = !fs.rw;
	fuse_reply_open(req, fi);
	return;
err:
	if (l)
		dirlist_free(l);
	free(l);
	fuse_reply_err(req, ret);
}

/*
 * Offsets: 0 ".", 1 "..", 2 + i the listing's entry i. With @plus every
 * entry is looked up (nodes created, lookup count raised) as it is added.
 */
static void readdir_common(fuse_req_t req, fuse_ino_t ino, size_t size,
			   off_t off, struct fuse_file_info *fi, bool plus)
{
	struct dirlist *l = (struct dirlist *)(uintptr_t)fi->fh;
	char *buf = malloc(size), *p = buf;
	size_t rem = size, need;
	off_t i;

	(void)ino;
	if (!buf) {
		fuse_reply_err(req, ENOMEM);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	for (i = off; i < (off_t)l->n + 2; i++) {
		struct fuse_entry_param ep = {
			.attr_timeout = ATTR_TIMEOUT, .entry_timeout = ENTRY_TIMEOUT,
		};
		const char *name = i == 0 ? "." : i == 1 ? ".." : l->d[i - 2].name;
		struct node *n = NULL;

		if (i < 2) {
			ep.attr.st_ino = i == 0 ? l->self_sino : l->parent_sino;
			ep.attr.st_mode = S_IFDIR;
		} else {
			struct node *dir = node_by_ino(l->self);

			if (l->d[i - 2].e.rec_err) {
				ep.attr.st_mode = l->d[i - 2].e.is_dir ? S_IFDIR :
					S_IFREG;
				ep.attr.st_ino = 0;
			} else {
				n = dent_node(&l->d[i - 2], dir);
				if (!n)
					break;
				node_stat(n, &ep.attr);
				ep.ino = n->ino;
			}
		}
		if (plus)
			need = fuse_add_direntry_plus(req, p, rem, name, &ep,
						      i + 1);
		else
			need = fuse_add_direntry(req, p, rem, name, &ep.attr,
						 i + 1);
		if (need > rem) {
			if (n && i >= 2)
				node_drop(n);	/* not handed out */
			break;
		}
		if (plus && n && i >= 2)
			n->nlookup++;
		else if (n && i >= 2)
			node_drop(n);
		p += need;
		rem -= need;
	}
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_buf(req, buf, size - rem);
	free(buf);
	test_hooks_lookup(i - off);
}

static void op_readdir(fuse_req_t req, fuse_ino_t ino, size_t size,
		       off_t off, struct fuse_file_info *fi)
{
	readdir_common(req, ino, size, off, fi, false);
}

static void op_readdirplus(fuse_req_t req, fuse_ino_t ino, size_t size,
			   off_t off, struct fuse_file_info *fi)
{
	readdir_common(req, ino, size, off, fi, true);
}

static void op_releasedir(fuse_req_t req, fuse_ino_t ino,
			  struct fuse_file_info *fi)
{
	struct dirlist *l = (struct dirlist *)(uintptr_t)fi->fh;
	struct node *n;

	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	if (n && n->open) {
		n->open--;
		node_drop(n);
	}
	pthread_mutex_unlock(&fs.lock);
	dirlist_free(l);
	free(l);
	fuse_reply_err(req, 0);
}

/* ---------- links ---------- */

/*
 * The Linux target of a symlink or junction (FR-013): the core's rule
 * (refs_reparse_target(), spec 006 FR-023) with the mount's drive letter
 * and the link's depth below the root, as UTF-8 with the stored
 * backslashes kept single; WSL's LX_SYMLINK: its UTF-8 target as stored
 * (spec 018 FR-001), ENAMETOOLONG when it does not fit @out. Return: its
 * length, or a negative errno.
 */
static int link_target(const struct node *n, char *out, size_t size)
{
	static u8 t16[2 * 4096];
	static char disp[3 * 4096 + 8];
	struct refs_reparse rp;
	const char *p;
	size_t k = 0;
	u32 units;
	int ret;

	ret = refs_reparse_read(fs.ns, &n->e, &rp);
	if (ret)
		return ret;
	if (rp.tag == REFS_TAG_LX_SYMLINK) {
		const u8 *lt;
		u32 llen;

		ret = refs_reparse_lx_target(&rp, &lt, &llen);
		if (!ret && llen >= size)
			ret = -ENAMETOOLONG;
		if (!ret) {
			memcpy(out, lt, llen);
			out[llen] = 0;
			ret = llen;
		}
		refs_reparse_free(&rp);
		return ret;
	}
	ret = refs_reparse_target(&rp, fs.drive, n->level ? n->level - 1 : 0,
				  t16, 4096, &units);
	refs_reparse_free(&rp);
	if (ret)
		return ret;
	refs_utf16_to_display(t16, units, disp, sizeof(disp));
	/* the display form doubles backslashes: undo for the target text */
	for (p = disp; *p && k < size - 1; p++) {
		if (p[0] == '\\' && p[1] == '\\')
			p++;
		out[k++] = *p;
	}
	out[k] = 0;
	return k;
}

static void op_readlink(fuse_req_t req, fuse_ino_t ino)
{
	char target[4096];	/* used after the lock: never static */
	struct node *n;
	int ret;

	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	wr_sync(n);
	if (!n)
		ret = -ENOENT;
	else if (!is_link(n) && !is_lxlink(n))
		ret = -EINVAL;
	else
		ret = link_target(n, target, sizeof(target));
	if (ret >= 0) {
		pthread_mutex_unlock(&fs.lock);
		fuse_reply_readlink(req, target);
		return;
	}
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, fuse_err(ret));
}

/* ---------- files ---------- */

struct fileh {
	struct refs_stream *s;
	struct node *n;
	struct fileh *prev, *next;	/* rw: fs.files */
	bool wr;			/* rw: opened for writing */
	struct refs_wusn_hctx uh;	/* rw: the handle's journal reasons */
	struct refs_whandle wh;		/* rw: its open period (F-USN-010) */
};

/* The stream a file handle reads (rw: opened at the first read) */
static int fh_stream(struct fileh *h)
{
	struct node *n = h->n;

	/* a stream file whose owner is gone (spec 042, node_refresh_virt()) */
	if (n->kind != NK_REAL && n->gone)
		return -ENOENT;
	if (n->kind == NK_SFILE)	/* a named stream (spec 009) */
		return refs_stream_open(fs.ns, &n->e, REFS_S_NAMED, n->sname,
					n->slen, &h->s);
	if (n->kind == NK_SNAPFILE)	/* a snapshot (spec 014) */
		return refs_stream_open(fs.ns, &n->e, REFS_S_SNAPSHOT,
					n->sname, n->slen, &h->s);
	return refs_stream_open(fs.ns, &n->e, REFS_S_DATA, NULL, 0, &h->s);
}

/*
 * The last handle of a node is gone: a rename over it goes on. FUSE sends
 * RELEASE after close(2) has returned, so a rename right after the close
 * can arrive first.
 */
static pthread_cond_t last_close = PTHREAD_COND_INITIALIZER;

/* The close of a file handle (its RELEASE), with fs.lock held */
static void fh_close(struct fileh *h)
{
	if (h->s)
		refs_stream_close(h->s);
	if (fs.rw) {
		wr_list_del(h);
		if (h->n->kind == NK_REAL)
			wr_release(h);
	}
	if (h->n->open) {
		h->n->open--;
		if (!h->n->open)
			pthread_cond_broadcast(&last_close);
		node_drop(h->n);
	}
}

/*
 * O_TRUNC: libfuse asks the kernel for atomic_o_trunc, so the size goes
 * to 0 here and no setattr follows. Through the open handle, as Windows
 * records an open with truncate: "Data truncation", then the handle's
 * further reasons (F-WR-032); an empty file stays as it is, as a
 * SetLength to the current size writes nothing (F-USN-010).
 */
static int fh_trunc(struct fileh *h)
{
	struct node *n = h->n;
	struct stat st;

	if (n->kind == NK_SFILE) {	/* a named stream (spec 009) */
		node_stat(n, &st);
		return st.st_size ? wr_stream_change(n, NULL, 0, 0, true) : 0;
	}
	if (n->kind != NK_REAL || !n->e.rec.size)
		return 0;
	wr_what = "open with truncate";
	return wr_setsize(n, h, 0, fwr_now());
}

static void op_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	bool wr = (fi->flags & O_ACCMODE) != O_RDONLY ||
		  (fi->flags & (O_TRUNC | O_APPEND));
	struct fileh *h;
	struct node *n;
	int ret = 0;

	if (wr && !fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	h = calloc(1, sizeof(*h));
	if (!h) {
		fuse_reply_err(req, ENOMEM);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	if (n && n->stale)
		node_refresh(n);
	if (!n)
		ret = -ENOENT;
	else if (n->kind == NK_SNAPFILE)
		ret = wr ? -EROFS : 0;		/* snapshots stay (2.4) */
	else if (n->kind == NK_SFILE)
		ret = wr ? wr_pre() : 0;	/* streams: whole rewrites */
	else if (n->kind != NK_REAL || n->e.is_dir)
		ret = -EISDIR;
	else if (is_special(n))	/* as Linux answers for a socket */
		ret = -ENXIO;
	else if (wr)
		ret = wr_pre();
	if (!ret && wr)
		ret = wr_ro(n);
	h->n = n;
	/* read-only: the stream now; rw: at the first read (commits) */
	if (!ret && !fs.rw)
		ret = fh_stream(h);
	if (!ret && fs.rw && n->kind == NK_REAL)
		ret = wr_hopen(h);
	if (!ret) {
		h->wr = wr;
		n->open++;
		if (fs.rw && n->kind == NK_REAL) {
			fs.nopen++;
			fs.nwopen += wr;
			wr_list_add(h);
		} else if (fs.rw) {
			wr_list_add(h);
		}
		if (fs.rw && (fi->flags & O_TRUNC)) {
			ret = fh_trunc(h);
			if (ret)	/* no RELEASE follows a failed OPEN */
				fh_close(h);
		}
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret) {
		free(h);
		fuse_reply_err(req, fuse_err(ret));
		return;
	}
	fi->fh = (uintptr_t)h;
	fi->keep_cache = !fs.rw;	/* the volume never changes (FR-022) */
	fuse_reply_open(req, fi);
}

/*
 * A read through the stream layer (FR-020): holes and unwritten ranges as
 * zeros, checksums verified; a failure is EIO or EOPNOTSUPP for this
 * request only, logged once per file (rate-limited).
 */
static void op_read(fuse_req_t req, fuse_ino_t ino, size_t size, off_t off,
		    struct fuse_file_info *fi)
{
	struct fileh *h = (struct fileh *)(uintptr_t)fi->fh;
	char *buf = malloc(size ? size : 1);
	u32 done = 0;
	int ret;

	if (!buf) {
		fuse_reply_err(req, ENOMEM);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	ret = 0;
	if (fs.rw) {
		wr_sync(h->n);
		if (!h->s)
			ret = fh_stream(h);
	}
	if (!ret)
		ret = refs_stream_read(h->s, off, buf, size, &done);
	if (ret)
		refs_log_ratelimited(REFS_LOG_WARN,
				     "inode %llu: read at offset %lld failed (%d)",
				     (unsigned long long)ino, (long long)off,
				     ret);
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, fuse_err(ret));
	else
		fuse_reply_buf(req, buf, done);
	free(buf);
}

/* SEEK_DATA and SEEK_HOLE from the extent map (FR-021) */
static void op_lseek(fuse_req_t req, fuse_ino_t ino, off_t off, int whence,
		     struct fuse_file_info *fi)
{
	struct fileh *h = (struct fileh *)(uintptr_t)fi->fh;
	struct refs_stream_info si;
	bool mapped, want_data = whence == SEEK_DATA;
	u64 pos = off, start, len;
	int ret = 0;

	(void)ino;
	if (whence != SEEK_DATA && whence != SEEK_HOLE) {
		fuse_reply_err(req, EINVAL);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	if (fs.rw) {
		wr_sync(h->n);
		if (!h->s && fh_stream(h)) {
			ret = -EIO;
			goto out;
		}
	}
	refs_stream_stat(h->s, &si);
	if (off < 0 || (u64)off >= si.size) {
		ret = -ENXIO;
		goto out;
	}
	for (;;) {
		ret = refs_stream_map(h->s, pos, &start, &len, &mapped);
		if (ret == -ENXIO) {	/* the end: a hole there, no data */
			ret = whence == SEEK_HOLE ? 0 : -ENXIO;
			pos = si.size;
			break;
		}
		if (ret || mapped == want_data)
			break;
		pos += len;
	}
out:
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, ret == -ENXIO ? ENXIO : fuse_err(ret));
	else
		fuse_reply_lseek(req, pos);
}

static void op_release(fuse_req_t req, fuse_ino_t ino,
		       struct fuse_file_info *fi)
{
	struct fileh *h = (struct fileh *)(uintptr_t)fi->fh;

	(void)ino;
	pthread_mutex_lock(&fs.lock);
	fh_close(h);
	pthread_mutex_unlock(&fs.lock);
	free(h);
	fuse_reply_err(req, 0);
}

static void op_statfs(fuse_req_t req, fuse_ino_t ino)
{
	struct statvfs sv = {};

	(void)ino;
	pthread_mutex_lock(&fs.lock);
	sv.f_bsize = fs.cluster_size;
	sv.f_frsize = fs.cluster_size;
	sv.f_blocks = fs.vol->vbr.clusters;
	sv.f_namemax = 6 * REFS_NS_NAME_MAX;	/* bytes (review finding 22) */
	sv.f_flag = fs.rw ? 0 : ST_RDONLY;
	if (fs.rw) {	/* the margin left out (spec 037 FR-015) */
		sv.f_bfree = refs_wsess_free_clusters(&fs.w);
		sv.f_bavail = sv.f_bfree;
	}
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_statfs(req, &sv);
}

/* ---------- read-write (spec 037) ---------- */

/*
 * Reads and the open transaction (FR-006). The reader has no view of the
 * transaction's dirty set, so a read that could see a change of the open
 * transaction commits it first: a lookup of a name created, deleted or
 * renamed in it, any access to a node it changed, a directory listing
 * while anything is uncommitted. Other reads see the last commit, which
 * equals the transaction's state for everything it did not touch (the
 * core is the only writer). Our own choice (no on-disk rule).
 */
#define TOUCH_SLOTS	65536
static u64 touched[TOUCH_SLOTS];	/* (directory, upcased name) keys */
static u32 ntouched;

static u64 touch_key(u64 dir, const u8 *n16, u16 units)
{
	u64 h = 0xCBF29CE484222325ULL ^ dir;
	u16 i;

	for (i = 0; i < units; i++) {
		u16 c = refs_le16(n16 + 2 * i);

		if (fs.ns && fs.ns->upcase)
			c = fs.ns->upcase[c];
		h = (h ^ c) * 0x100000001B3ULL;
	}
	return h ? h : 1;
}

static void touch(u64 dir, const u8 *n16, u16 units)
{
	u64 k = touch_key(dir, n16, units);
	u32 i = k % TOUCH_SLOTS;

	while (touched[i] && touched[i] != k)
		i = (i + 1) % TOUCH_SLOTS;
	if (!touched[i]) {
		touched[i] = k;
		ntouched++;
	}
}

static bool touched_has(u64 dir, const u8 *n16, u16 units)
{
	u64 k;
	u32 i;

	if (!ntouched)
		return false;
	k = touch_key(dir, n16, units);
	for (i = k % TOUCH_SLOTS; touched[i]; i = (i + 1) % TOUCH_SLOTS)
		if (touched[i] == k)
			return true;
	return false;
}

/*
 * The inode number of node @n, whose identity becomes @id. A 3.4 move to
 * another folder or back home (F-REC-023, F-WR-123: the record keeps the
 * file ID it had, which Windows reports as the file ID, so only the moved
 * flag of the identity changes) keeps the number: the new identity takes
 * it in the table, and the old identity gets a new one from the counter,
 * so a file that later has the old identity does not share it. Anything
 * else (another file now, or a live node of the new identity): the
 * number of the new identity.
 */
static void node_resino(struct node *n, const struct refs_file_id *id,
			bool dir)
{
	struct refs_file_id old = { n->dir_id, n->file_number, n->moved };
	struct node *o = node_find(NK_REAL, id, NULL, 0);
	u64 sino;

	if (!dir && id->moved != old.moved && id->dir == old.dir &&
	    id->number == old.number && (!o || o == n)) {
		sino = SINO_TABLE | ++fs.sino_next;
		if (!sino_keep(NK_REAL, id, false, NULL, 0, n->sino) &&
		    !sino_keep(NK_REAL, &old, false, NULL, 0, sino))
			return;
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs-fuse: no memory for the inode number of a moved file");
	}
	sino = sino_of(NK_REAL, id, dir, NULL, 0);
	if (sino)
		n->sino = sino;
}

/* Move a node to the identity of @e (a 3.4 move, a refreshed entry) */
static void node_rekey(struct node *n, const struct refs_entry *e)
{
	struct refs_file_id id;
	struct node **pp;

	refs_entry_id(e, &id);
	if (id.dir == n->dir_id && id.number == n->file_number &&
	    id.moved == n->moved)
		return;
	node_resino(n, &id, e->is_dir);
	for (pp = &fs.by_id[n->h]; *pp; pp = &(*pp)->next_id)
		if (*pp == n) {
			*pp = n->next_id;
			break;
		}
	n->dir_id = id.dir;
	n->file_number = id.number;
	n->moved = id.moved;
	n->h = hash_id(n->kind, &id, n->sname, n->slen);
	n->next_id = fs.by_id[n->h];
	fs.by_id[n->h] = n;
}

static void node_set_entry(struct node *n, const struct refs_entry *e)
{
	n->e = *e;
	if (e->name && e->name_len) {
		memmove(n->name16, e->name, 2 * e->name_len);
		n->e.name = n->name16;
	} else {
		n->e.name = NULL;
	}
	if (n->kind == NK_REAL)
		node_rekey(n, e);
}

/*
 * rw: the name a lookup just found in @p addresses node @n from now on (a
 * file with several names keeps a valid one when another is deleted or
 * renamed); its entry is the committed one. A changed node keeps its
 * newer entry.
 */
static void node_readdress(struct node *n, const struct refs_entry *e,
			   const struct node *p)
{
	if (n->kind != NK_REAL || n->wdirty)
		return;
	/*
	 * a file with several names found by another one: the address it had
	 * becomes the alternative (it was a name the file still has), so a
	 * delete of the name found now leaves a valid address (a link, then
	 * a delete of the first name: writes through the link failed with
	 * ENOENT, round-trip set 2)
	 */
	if (e->rec.link_count > 1 && n->e.name_len && !n->gone &&
	    !same_name(n->pdir, n->e.name, n->e.name_len, p->e.dir_id,
		       e->name, e->name_len))
		node_set_alt(n, n->pdir, n->e.name, n->e.name_len);
	node_set_entry(n, e);
	n->pdir = p->e.dir_id;
	n->parent = p->ino;
	n->stale = false;
	n->gone = false;
}

static int sfile_size(void *ctx, const struct refs_map_stream *ms)
{
	struct node *n = ctx;

	if (ms->se->name_len == n->slen &&
	    !memcmp(ms->se->name, n->sname, 2U * n->slen)) {
		n->ssize = ms->se->size;
		return REFS_ITER_STOP;
	}
	return 0;
}

/*
 * A node of the stream folder after a commit (spec 042 FR-020): its
 * owner's entry as the volume has it now. The owner's node, when there is
 * one and it still has the identity, gives it; else a directory is found
 * by its object ID and a file by its identity among the names of the
 * directory its name was in (refs_ns_find_id(): a rename there and a
 * second name keep it). The record must have the creation time it had (a
 * deleted owner's IDs given to a new file do not count). An owner not
 * found (deleted, or moved to another directory) leaves the node gone:
 * lookups below it and its stream answer ENOENT, never another file's.
 */
static void node_refresh_virt(struct node *n)
{
	static u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_file_id id = { n->dir_id, n->file_number, n->moved };
	struct node *r = node_find(NK_REAL, &id, NULL, 0);
	struct refs_entry e = n->e;
	int ret;

	if (r && r != n) {
		node_refresh(r);
		if (!r->gone && r->dir_id == id.dir &&
		    r->file_number == id.number && r->moved == id.moved &&
		    !r->e.rec_err && r->e.rec.t.creation == n->e.rec.t.creation) {
			node_set_entry(n, &r->e);
			n->gone = false;
			goto size;
		}
	}
	if (n->e.is_dir)
		ret = refs_ns_stat_dir(fs.ns, n->e.dir_id, &e.rec);
	else
		ret = refs_ns_find_id(fs.ns, n->pdir ? n->pdir : n->e.dir_id,
				      &id, n->e.name, n->e.name_len, &e, stored);
	if (!ret && (e.rec_err || (!n->e.rec_err &&
				   e.rec.t.creation != n->e.rec.t.creation)))
		ret = e.rec_err && e.rec_err != -ENOENT ? e.rec_err : -ENOENT;
	if (ret == -ENOENT || ret == -ENOTDIR) {
		n->gone = true;
		return;
	}
	if (ret) {
		n->stale = true;	/* tried again at the next use */
		return;
	}
	e.rec_err = 0;
	node_set_entry(n, &e);
	n->gone = false;
size:
	if (n->kind == NK_SFILE)
		refs_map_streams(fs.ns, &n->e, sfile_size, n);
}

/* @n's entry as of the last commit (rw: after a change was committed) */
static void node_refresh(struct node *n)
{
	static u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	int ret;

	/* a changed node's entry is newer than the commit: keep it */
	if (!n->stale || n->wdirty)
		return;
	n->stale = false;
	if (n->kind != NK_REAL) {
		node_refresh_virt(n);
		return;
	}
	if (n->gone)
		return;
	if (n->ino == FUSE_ROOT_ID)
		ret = refs_ns_resolve(fs.ns, stored, 0, &e, stored);
	else if (n->e.name_len)
		ret = refs_ns_lookup(fs.ns, n->pdir, n->e.name, n->e.name_len,
				     &e, stored);
	else
		return;
	if (ret == -ENOENT && n->alt_len) {	/* its second name */
		ret = refs_ns_lookup(fs.ns, n->alt_pdir, n->alt_name,
				     n->alt_len, &e, stored);
		if (!ret) {
			n->pdir = n->alt_pdir;
			n->alt_len = 0;
		}
	}
	if (ret == -ENOENT) {
		n->gone = true;
		return;
	}
	if (ret || e.rec_err)
		return;
	node_set_entry(n, &e);
}

/*
 * @n is changed by the operation that just ran: its entry first as of the
 * last commit (an -EAGAIN retry may have committed), then the change
 */
static void wr_dirty(struct node *n)
{
	if (n->stale)
		node_refresh(n);
	n->wdirty = true;
}

/* Does (@dir, @n16) name the same entry as the node's address? */
static bool same_name(u64 a, const u8 *an, u16 al, u64 b, const u8 *bn,
		      u16 bl)
{
	return a == b && touch_key(a, an, al) == touch_key(b, bn, bl);
}

/* A second name of a linked file: the address when the first goes */
static void node_set_alt(struct node *n, u64 pdir, const u8 *n16, u16 units)
{
	u8 *p = malloc(units ? 2U * units : 1);

	if (!p)
		return;
	memcpy(p, n16, 2U * units);
	free(n->alt_name);
	n->alt_name = p;
	n->alt_len = units;
	n->alt_pdir = pdir;
}

/* Name (@dir, @n16) of @n was deleted: keep an address that still exists */
static void node_name_gone(struct node *n, u64 dir, const u8 *n16, u16 units)
{
	if (n->alt_len && same_name(n->alt_pdir, n->alt_name, n->alt_len, dir,
				    n16, units)) {
		n->alt_len = 0;
		return;
	}
	if (!n->alt_len || !same_name(n->pdir, n->e.name, n->e.name_len, dir,
				      n16, units))
		return;
	memcpy(n->name16, n->alt_name, 2U * n->alt_len);
	n->e.name = n->name16;
	n->e.name_len = n->alt_len;
	n->pdir = n->alt_pdir;
	n->alt_len = 0;
}

/*
 * A node for an entry the operation just made: a node of the same identity
 * may be left from an entry deleted before (a number given again), so the
 * new entry and address replace whatever it held
 */
static void node_new_entry(struct node *n, const struct refs_entry *e,
			   const struct node *p)
{
	node_set_entry(n, e);
	n->pdir = p->e.dir_id;
	n->parent = p->ino;
	n->gone = false;
	n->stale = false;
	n->pending = false;
	n->alt_len = 0;
	n->wdirty = true;
}

/* After a commit or a poisoning: changed nodes read again, names clear */
static void wr_settle(void)
{
	struct node *n, *next;
	u32 i;

	fs.vol = fs.w.vol;
	fs.ns = fs.w.ns;
	memset(touched, 0, sizeof(touched));
	ntouched = 0;
	fs.list_all = false;
	for (i = 0; i < HASH_SIZE; i++)
		for (n = fs.by_ino[i]; n; n = next) {
			next = n->next_ino;
			/*
			 * no node_drop() here: the operation that commits
			 * may hold a node the kernel has not counted yet;
			 * unused nodes go at their forget (or are reused)
			 */
			if (n->wdirty || n->kind != NK_REAL) {
				n->wdirty = false;
				n->stale = true;
			}
		}
}

/* Commit the open transaction (FR-008); the stream handles reopen later */
static int wr_commit(void)
{
	struct fileh *h;
	int ret;

	if (!fs.rw || !fs.w.changed)
		return fs.rw && fs.w.poisoned ? -EIO : 0;
	for (h = fs.files; h; h = h->next)
		if (h->s) {
			refs_stream_close(h->s);
			h->s = NULL;
		}
	ret = refs_wsess_commit(&fs.w);
	wr_settle();
	test_hooks_commit();
	return ret;
}

/* Before reading @n: commit what it could see uncommitted, refresh it */
static void wr_sync(struct node *n)
{
	if (!fs.rw || !n)
		return;
	if (n->wdirty || (n->kind != NK_REAL && fs.w.changed))
		wr_commit();
	if (n->stale)
		node_refresh(n);
}

/*
 * The entry of name @n16 of directory @dir as the open transaction has it
 * (refs_wns_lookup(), 037 FR-006), without a commit; @changed: it may
 * differ from the last commit (reads of its streams commit first).
 * -EAGAIN for a hard-link name, which the reader resolves after a commit.
 * Without open changes the last commit is the transaction's view.
 */
static int wr_view(u64 dir, const u8 *n16, u16 units, struct refs_entry *e,
		   u8 *stored, bool *changed)
{
	struct refs_wns_ctx c;

	*changed = false;
	if (!fs.w.changed || fs.w.poisoned)
		return refs_ns_lookup(fs.ns, dir, n16, units, e, stored);
	wr_ctx(&c, NULL);
	return refs_wns_lookup(fs.w.tx, &c, dir, n16, units, e, stored,
			       changed);
}

/*
 * Before the attributes of @n are shown (lookup, getattr): a node changed
 * in the open transaction takes its entry from the transaction's view
 * (no commit); a folder its own record; else as wr_sync()
 */
static void wr_attr(struct node *n)
{
	static u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_record r;
	struct refs_entry e;
	bool changed;

	/*
	 * -o wsl: a node not yet holding its WSL values reads them from the
	 * last commit, so its uncommitted changes are committed first
	 */
	if (!fs.rw || !n || n->kind != NK_REAL || !n->wdirty || n->gone ||
	    !fs.w.changed || fs.w.poisoned || (fs.o.wsl && !n->wsl_read)) {
		wr_sync(n);
		return;
	}
	if (n->e.is_dir && !entry_is_link(&n->e)) {
		wr_ctx(&c, NULL);
		if (!refs_wns_stat_dir(fs.w.tx, &c, n->e.dir_id, &r)) {
			n->e.rec = r;
			return;
		}
	} else if (n->e.name_len && n->ino != FUSE_ROOT_ID &&
		   !wr_view(n->pdir, n->e.name, n->e.name_len, &e, stored,
			    &changed) && !e.rec_err) {
		node_set_entry(n, &e);
		return;
	}
	wr_sync(n);
}

/*
 * The core's is_open (034): file @number of directory @dir is open. The
 * core names a file by its record's folder and number; a file moved on 3.4
 * is keyed by its original file ID (F-REC-023, node_rekey()), so the open
 * handles' entries are asked too (spec 044 finding F3: a rename over such
 * a file replaced it while open)
 */
static bool wr_is_open(void *ctx, u64 dir, u64 number)
{
	struct refs_file_id id = { dir, number, false };
	struct fileh *h;
	struct node *n;
	u64 hdir, hnum;

	(void)ctx;
	if (!fs.nopen)
		return false;
	n = node_find(NK_REAL, &id, NULL, 0);
	if (n && n->open)
		return true;
	for (h = fs.files; h; h = h->next) {
		if (!h->n || h->n->kind != NK_REAL || !h->n->open ||
		    h->n->e.is_dir)
			continue;
		refs_entry_key(&h->n->e, &hdir, &hnum);
		if (hdir == dir && hnum == number)
			return true;
	}
	return false;
}

static void wr_ctx(struct refs_wns_ctx *c, struct fileh *h)
{
	refs_wsess_ctx(&fs.w, c);
	c->is_open = wr_is_open;
	c->usn_h = h && fs.w.usn ? &h->uh : NULL;
}

/*
 * The open period of a file handle (F-USN-010, 3.7 with the journal): the
 * name it was opened through. OPEN carries no name and refs-fuse keeps
 * one node per file, so the name is known only while the file has one
 * (an unlink of a name is refused while a handle of unknown name is open).
 */
static int wr_hopen(struct fileh *h)
{
	struct node *n = h->n;
	struct refs_wns_ctx c;
	bool one;

	memset(&h->wh, 0, sizeof(h->wh));
	wr_ctx(&c, NULL);
	if (!refs_wns_hperiods(&c))
		return 0;
	one = n->e.rec.link_count <= 1 && n->e.name_len && !n->alt_len;
	return refs_wns_hopen(&c, n->dir_id, n->file_number, n->pdir,
			      one ? n->e.name : NULL, one ? n->e.name_len : 0,
			      &h->wh);
}

/*
 * -EAGAIN (034): commit and run the operation once more; only when the
 * transaction holds changes (after a commit the base is its view, so a
 * second -EAGAIN ends the loop)
 */
static bool wr_again(int ret, struct refs_wns_ctx *c)
{
	if (!refs_wsess_again(&fs.w, ret) || wr_commit())
		return false;
	c->vol = fs.w.vol;
	c->upcase = fs.w.ns->upcase;
	return true;
}

static int wr_pre(void)
{
	return fs.rw ? refs_wsess_check(&fs.w) : -EROFS;
}

/*
 * A file with the read-only attribute stays unchanged (owner decision
 * 2026-12-07, refs_wns_ro_file()); a stream node or stream folder asks for
 * its owner, whose node holds the attributes as changed
 */
static int wr_ro(const struct node *n)
{
	struct refs_file_id id;
	struct node *r;

	if (!n || (n->kind != NK_REAL && n->kind != NK_SFILE &&
		   n->kind != NK_SLIST))
		return 0;
	if (n->kind != NK_REAL) {
		id = (struct refs_file_id){ n->dir_id, n->file_number,
					    n->moved };
		r = node_find(NK_REAL, &id, NULL, 0);
		if (r)
			n = r;
	}
	return refs_wns_ro_file(n->e.is_dir, n->e.rec.attributes) ? -EPERM : 0;
}

/*
 * F-WR-120 (owner 2026-12-07, refined 2026-12-08 "like Windows"): the
 * delete of a file or folder with the read-only attribute and a rename
 * over such a target are refused; its own rename and move are allowed
 */
static int wr_ro_del(const struct node *n)
{
	if (!n || n->kind != NK_REAL)
		return 0;
	return refs_wns_ro_del(n->e.rec.attributes) ? -EPERM : 0;
}

/*
 * FR-015: a change that adds @bytes of data is refused with ENOSPC before
 * the core runs when the allocator's budget (031: free less Total
 * Reserved, held clusters and the margin) does not hold the data plus 64
 * pages for its metadata. The core's own check
 * covers the data only; a page take that then fails inside the change
 * would fail the transaction (seen at a full volume, see IMPL-NOTES).
 * Our own bound, no on-disk value.
 */
static int wr_room(const struct refs_wsess_ask *q)
{
	if (refs_wsess_room(&fs.w, q))
		return 0;
	/*
	 * the open transaction holds what it freed (pages and clusters come
	 * back at its checkpoint, F-WR-051): commit, then ask again (spec
	 * 038: with changes batched a tidy-up of thousands of names filled
	 * the first metadata container with held pages)
	 */
	if (!fs.w.changed || fs.w.poisoned || wr_commit())
		return refs_wsess_no_room(&fs.w);
	return refs_wsess_room(&fs.w, q) ? 0 : refs_wsess_no_room(&fs.w);
}

/* Room for @bytes of data without a place in a file; 0: for a new name */
static int wr_space(u64 bytes)
{
	const struct refs_wsess_ask q = {
		.data = (bytes + fs.cluster_size - 1) / fs.cluster_size };

	return wr_room(&q);
}

/*
 * Room to write @bytes into file @n up to @end, or (@bytes 0) to grow it to
 * @end. Its allocated size may be older than the open transaction: the core
 * then finds the missing clusters itself before it changes anything.
 */
static int wr_space_file(const struct node *n, u64 end, u64 bytes)
{
	const struct refs_record *r = &n->e.rec;
	const struct refs_wsess_ask q = {
		.data = (bytes + fs.cluster_size - 1) / fs.cluster_size,
		.file = true,
		.has = r->size > r->alloc_size ? r->size : r->alloc_size,
		.end = end,
		.sparse = r->attributes & REFS_ATTR_SPARSE };

	return wr_room(&q);
}

/* After a core call: account, poison, commit at a bound (FR-008, FR-009) */
static int wr_post(int ret, u64 data)
{
	bool was = fs.w.poisoned;

	if (ret == -EOPNOTSUPP)
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs-fuse: not supported yet: %s on this entry",
				     wr_what);

	if (ret == -EAGAIN && !fs.w.poisoned)
		ret = -EIO;	/* the commit before the retry failed */
	ret = refs_wsess_done(&fs.w, ret, data);
	if (!was && fs.w.poisoned)
		wr_settle();
	else if (!ret && (refs_wsess_due(&fs.w) || ntouched > TOUCH_SLOTS / 2))
		wr_commit();
	return ret;
}

/* A name from FUSE in the stored form; Win32 rules are the core's */
static int wr_name(const char *name, u8 *out, u16 *units)
{
	size_t u = 0;
	int ret = refs_display_to_utf16(name, strlen(name), out,
					REFS_NS_NAME_MAX, &u);

	if (ret)
		return ret == -ENAMETOOLONG ? ret : -EINVAL;
	if (!u)
		return -EINVAL;
	*units = (u16)u;
	return 0;
}

/* A real directory node of the volume, refreshed */
static struct node *wr_dir(fuse_ino_t ino, int *err)
{
	struct node *n = node_by_ino(ino);

	*err = 0;
	if (!n || n->gone) {
		*err = -ENOENT;
		return NULL;
	}
	if (n->kind != NK_REAL) {
		*err = -EPERM;	/* the stream folder (FR-012) */
		return NULL;
	}
	if (n->stale)
		node_refresh(n);
	if (!n->e.is_dir || is_link(n)) {
		*err = -ENOTDIR;
		return NULL;
	}
	return n;
}

/* A real file or directory node addressed by its name (not the root) */
static struct node *wr_node(fuse_ino_t ino, int *err)
{
	struct node *n = node_by_ino(ino);

	*err = 0;
	if (!n || n->gone) {
		*err = -ENOENT;
		return NULL;
	}
	if (n->kind != NK_REAL) {
		*err = -EOPNOTSUPP;
		return NULL;
	}
	if (n->stale)
		node_refresh(n);
	if (n->ino == FUSE_ROOT_ID || !n->e.name_len) {
		*err = -EPERM;	/* the root has no name to change it by */
		return NULL;
	}
	return n;
}

/* The entry @n16 of directory @p as committed (a commit first if touched) */
static struct node *wr_child(struct node *p, const u8 *n16, u16 units,
			     int *err)
{
	static u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	struct node *n;
	bool viewed = false, changed = false;

	/* a touched name: the transaction's view (a hard link's: commit) */
	if (touched_has(p->e.dir_id, n16, units)) {
		*err = wr_view(p->e.dir_id, n16, units, &e, stored, &changed);
		if (*err == -EAGAIN)
			wr_commit();
		else
			viewed = true;
	}
	if (refs_wpend_lookup(&fs.w.pend, fs.ns->upcase, false, p->e.dir_id,
			      n16, units)) {
		*err = -ENOENT;
		return NULL;
	}
	if (!viewed)
		*err = refs_ns_lookup(fs.ns, p->e.dir_id, n16, units, &e,
				      stored);
	if (!*err && e.rec_err)
		*err = e.rec_err;
	if (*err)
		return NULL;
	n = node_get(&e, p);
	if (!n) {
		*err = -ENOMEM;
		return NULL;
	}
	node_readdress(n, &e, p);
	if (changed)
		n->wdirty = true;
	return n;
}

static u64 ts_ft(const struct timespec *ts)
{
	return (u64)((s64)ts->tv_sec * 10000000LL + ts->tv_nsec / 100 +
		     (s64)FILETIME_UNIX);
}

/* The entry of a new file or directory, until the commit reads it */
static void wr_new_entry(struct refs_entry *e, const u8 *n16, u16 units,
			 u64 dir, u64 number, bool is_dir, u64 now)
{
	memset(e, 0, sizeof(*e));
	e->name = n16;
	e->name_len = units;
	e->subtype = 1;
	e->dir_id = dir;
	e->file_number = number;
	e->is_dir = is_dir;
	e->rec.is_dir = is_dir;
	e->rec.t.creation = now;
	e->rec.t.write = now;
	e->rec.t.change = now;
	e->rec.t.access = now;
	e->rec.attributes = is_dir ? 0x10 : 0x20;
	e->rec.link_count = 1;
	e->rec.file_number = number;
}

static void wr_list_add(struct fileh *h)
{
	h->prev = NULL;
	h->next = fs.files;
	if (fs.files)
		fs.files->prev = h;
	fs.files = h;
}

static void wr_list_del(struct fileh *h)
{
	if (h->prev)
		h->prev->next = h->next;
	else if (fs.files == h)
		fs.files = h->next;
	if (h->next)
		h->next->prev = h->prev;
	h->prev = NULL;
	h->next = NULL;
}

/*
 * The last close of a file handle: its journal Close record (036); the
 * last release of a file unlinked while open deletes it (FR-013, 034
 * FR-027; F-USN-009 for its record)
 */
/*
 * A pending delete ran (the last release): a create waiting for its name
 * goes on. FUSE sends RELEASE after close(2) has returned, so a create of
 * the same name right after the close can arrive first.
 */
static pthread_cond_t pend_done = PTHREAD_COND_INITIALIZER;

static void wr_release(struct fileh *h)
{
	static u8 n16[2 * REFS_NS_NAME_MAX];
	struct node *n = h->n;
	struct refs_wns_ctx c;
	u64 now = fwr_now(), dir = 0;
	u16 units = 0;
	int ret = 0;

	wr_what = "the last close";
	if (fs.nopen)
		fs.nopen--;
	if (h->wr && fs.nwopen)
		fs.nwopen--;
	if (wr_pre()) {
		refs_wpend_hput(&fs.w.pend, &h->wh);
		return;
	}
	if (n->stale)
		node_refresh(n);
	if (h->wh.f) {
		/* F-USN-010: a name held by this handle may go now */
		struct refs_wns_hgone g;

		wr_ctx(&c, NULL);
		do {
			ret = refs_wns_hclose(fs.w.tx, &c, &h->wh, now, &g);
		} while (wr_again(ret, &c));
		refs_wpend_hput(&fs.w.pend, &h->wh);
		if (!ret && g.removed) {
			touch(g.dir_id, g.name, g.units);
			node_name_gone(n, g.dir_id, g.name, g.units);
			wr_dirty(n);
			fs.list_all = true;	/* its folder's listing */
		}
		if (!ret && g.final)
			n->pending = true;	/* the delete below */
		if (ret == -EOPNOTSUPP)
			refs_log_ratelimited(REFS_LOG_WARN,
					     "refs-fuse: not supported yet: the delete of a name unlinked while open; it stays hidden until the unmount");
		ret = wr_post(ret == -EOPNOTSUPP ? 0 : ret, 0);
		pthread_cond_broadcast(&pend_done);
		if (ret)
			return;
		ret = 0;
	}
	if (n->pending && n->open == 1) {
		ret = refs_wpend_drop(&fs.w.pend, n->dir_id, n->file_number,
				      &dir, n16, &units);
		n->pending = false;
		if (ret)
			return;
		wr_ctx(&c, NULL);
		c.usn_open_delete = true;
		n->open--;	/* not open any more for the core's check */
		do {
			refs_wsess_margin_use(&fs.w, true);
			ret = refs_wns_unlink(fs.w.tx, &c, dir, n16, units, now);
			refs_wsess_margin_use(&fs.w, false);
		} while (wr_again(ret, &c));
		n->open++;
		if (!ret) {
			/*
			 * a lookup of the name must not find the committed
			 * entry (a create of it right after the close got
			 * the deleted file's node: its setattr ENOENT)
			 */
			touch(dir, n16, units);
			/*
			 * only the file's last known name makes it gone: a
			 * hard link's name deleted while open leaves the
			 * other names (seed 60847: RELEASE after the next
			 * UNLINK under load, then ENOENT through the others)
			 */
			if (!n->alt_len && same_name(n->pdir, n->e.name,
						     n->e.name_len, dir, n16,
						     units))
				n->gone = true;
			else
				node_name_gone(n, dir, n16, units);
			wr_dirty(n);
			fs.list_all = true;	/* its folder's listing */
		}
		ret = wr_post(ret, 0);
		/*
		 * refused before a change (what is not built yet, for example
		 * a data table that grew past one level after the unlink): the
		 * name stays hidden and held until the unmount, after which
		 * the file is back as after a crash (F-WR-082), not under the
		 * running mount (spec 038)
		 */
		if (ret == -EOPNOTSUPP &&
		    !refs_wpend_add(&fs.w.pend, dir, n16, units, n->dir_id,
				    n->file_number)) {
			n->pending = true;
			refs_log_ratelimited(REFS_LOG_WARN,
					     "refs-fuse: not supported yet: the delete of a file unlinked while open; it stays hidden until the unmount");
			ret = 0;
		}
		pthread_cond_broadcast(&pend_done);
		if (ret)
			refs_log_ratelimited(REFS_LOG_WARN,
					     "refs-fuse: the delete of a file unlinked while open failed (%d); its name is back",
					     ret);
		return;
	}
	if (!fs.w.usn || !h->uh.reasons || n->gone || !n->e.name_len)
		return;
	wr_ctx(&c, h);
	do {
		ret = refs_wns_usn_close(fs.w.tx, &c, n->pdir, n->e.name,
					 n->e.name_len, now);
	} while (wr_again(ret, &c));
	wr_post(ret, 0);
}

/*
 * Writes into the stream folder (spec 009 mapping, 037 FR-012): the core
 * takes a named stream's whole content (035 `refs_wns_stream_write()`),
 * so a write, a truncate or an extend of a stream file reads the stream,
 * changes the copy and writes it back whole. Our own bound on that copy.
 */
#define WR_STREAM_MAX	(8U << 20)

/* The owner of stream node @n as the core addresses it */
static int wr_owner(struct node *n, u64 *dir, const u8 **name, u16 *units,
		    struct node **real)
{
	struct refs_file_id id = { n->dir_id, n->file_number, n->moved };
	struct node *r = node_find(NK_REAL, &id, NULL, 0);

	*real = r;
	if (r && !r->gone && r->e.name_len && r->ino != FUSE_ROOT_ID) {
		if (r->stale)
			node_refresh(r);
		*dir = r->pdir;
		*name = r->e.name;
		*units = r->e.name_len;
		return 0;
	}
	if (n->e.is_dir || !n->e.name_len)
		return -EOPNOTSUPP;	/* streams on folders: 035 T028 */
	*dir = n->e.dir_id;
	*name = n->e.name;
	*units = n->e.name_len;
	return 0;
}

/* The stream's content as committed, into a buffer of @room bytes */
static int wr_stream_read(struct node *n, u8 *buf, u64 room, u64 *size)
{
	struct refs_stream_info si;
	struct refs_stream *st;
	u32 done = 0;
	int ret;

	wr_sync(n);
	ret = refs_stream_open(fs.ns, &n->e, REFS_S_NAMED, n->sname, n->slen,
			       &st);
	if (ret == -ENOENT) {
		*size = 0;
		return 0;
	}
	if (ret)
		return ret;
	refs_stream_stat(st, &si);
	ret = si.size > room ? -EFBIG : 0;
	if (!ret && si.size)
		ret = refs_stream_read(st, 0, buf, (u32)si.size, &done);
	if (!ret && done != si.size)
		ret = -EIO;
	refs_stream_close(st);
	*size = si.size;
	return ret;
}

/* Write stream node @n whole: @size bytes of @buf */
static int wr_stream_put(struct node *n, const u8 *buf, u64 size)
{
	struct refs_wns_ctx c;
	struct node *real = NULL;
	const u8 *name = NULL;
	u64 dir = 0, now = fwr_now();
	u16 units = 0;
	int ret = wr_owner(n, &dir, &name, &units, &real);

	if (!ret)
		ret = wr_ro(n);
	if (!ret)
		ret = wr_space(size);
	if (ret)
		return ret;
	wr_ctx(&c, NULL);
	do {
		ret = refs_wns_stream_write(fs.w.tx, &c, dir, name, units,
					    n->sname, n->slen, buf, (u32)size,
					    now);
	} while (wr_again(ret, &c));
	if (!ret) {
		if (real)
			wr_dirty(real);
		n->ssize = size;
		n->wdirty = true;
	}
	return wr_post(ret, size);
}

/* write(2) or a size change of a stream file */
static int wr_stream_change(struct node *n, const char *data, size_t len,
			    u64 off, bool resize)
{
	u64 size = 0, end = resize ? off : off + len;
	u8 *buf;
	int ret;

	if (end > WR_STREAM_MAX)
		return -EFBIG;
	buf = calloc(1, WR_STREAM_MAX);
	if (!buf)
		return -ENOMEM;
	ret = wr_stream_read(n, buf, WR_STREAM_MAX, &size);
	if (!ret) {
		if (resize) {
			if (end > size)
				memset(buf + size, 0, end - size);
			size = end;
		} else {
			if (off > size)
				memset(buf + size, 0, off - size);
			memcpy(buf + off, data, len);
			if (end > size)
				size = end;
		}
		ret = wr_stream_put(n, buf, size);
	}
	free(buf);
	return ret;
}

/* create in a stream folder: a new empty stream of the folder's owner */
static int wr_stream_create(struct node *p, const char *name,
			    struct node **out)
{
	static u8 sn[2 * REFS_NS_NAME_MAX];
	struct node *n;
	u16 su = 0;
	int ret;

	if (p->kind != NK_SLIST)
		return -EPERM;
	if (!refs_map_name_ok(name, strlen(name)) ||
	    !strcmp(name, REFS_MAP_SNAPDIR))
		return -EINVAL;
	ret = wr_name(name, sn, &su);
	if (ret)
		return ret;
	n = node_get_kind(NK_SFILE, &p->e, p, sn, su, 0);
	if (!n)
		return -ENOMEM;
	ret = wr_stream_put(n, NULL, 0);
	if (ret) {
		node_drop(n);
		return ret;
	}
	*out = n;
	return 0;
}

/* unlink in a stream folder: delete the stream */
static int wr_stream_delete(struct node *p, const char *name)
{
	static u8 sn[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct node *real = NULL;
	const u8 *oname = NULL;
	u64 dir = 0, now = fwr_now();
	u16 su = 0, units = 0;
	int ret;

	if (p->kind != NK_SLIST)
		return -EPERM;
	ret = wr_name(name, sn, &su);
	if (!ret)
		ret = wr_owner(p, &dir, &oname, &units, &real);
	if (!ret)
		ret = wr_ro(p);
	if (ret)
		return ret;
	wr_ctx(&c, NULL);
	do {
		ret = refs_wns_stream_delete(fs.w.tx, &c, dir, oname, units, sn,
					     su, now);
	} while (wr_again(ret, &c));
	if (!ret && real)
		wr_dirty(real);
	if (!ret)
		p->wdirty = true;
	return wr_post(ret, 0);
}

/*
 * What a new file is made of besides its name (spec 018 T012): a reparse
 * buffer (symlink, FIFO, socket; refs_wns_create_rp()) or a device node
 * (refs_wns_create_dev()); both NULL for a regular file
 */
struct wr_kind {
	const u8 *rp;
	u32 rplen;
	const struct refs_wns_dev *dev;
};

/*
 * The entry of a symlink or special file just made, as the open transaction
 * has it (its tag, link count and size), so the node shows its type at
 * once; a device node is committed first (as the kernel's
 * refs_kns_new_rp()), so its $LXDEV and LX EAs read from the last commit
 */
static int wr_made(const struct wr_kind *k, u64 dir, const u8 *n16,
		   u16 units, struct refs_entry *e)
{
	static u8 stored[2 * REFS_NS_NAME_MAX];
	bool changed = false;
	int ret = 0;

	if (k->dev) {
		ret = wr_commit();
		if (!ret && fs.w.poisoned)
			ret = -EIO;
	}
	if (!ret)
		ret = wr_view(dir, n16, units, e, stored, &changed);
	if (ret == -EAGAIN && !wr_commit())
		ret = wr_view(dir, n16, units, e, stored, &changed);
	if (!ret && e->rec_err)
		ret = e->rec_err;
	if (ret)
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs-fuse: %s: the new entry did not read back (%d)",
				     wr_what, ret);
	return ret;
}

/*
 * create, mknod: the new file, opened when @fi is given; @k: a symlink or
 * special file (spec 018 T012), NULL for a regular file
 */
static void wr_create(fuse_req_t req, fuse_ino_t parent, const char *name,
		      struct fuse_file_info *fi, const struct wr_kind *k)
{
	static u8 n16[2 * REFS_NS_NAME_MAX];
	struct fuse_entry_param ep = {
		.attr_timeout = ATTR_TIMEOUT, .entry_timeout = ENTRY_TIMEOUT,
	};
	struct fileh *h = NULL;
	struct refs_wns_ctx c;
	struct refs_wns_new nw = {};
	struct refs_entry e;
	struct node *p = NULL, *n = NULL;
	struct timespec until;
	u16 units = 0;
	u64 now = fwr_now();
	bool waited = false;
	int ret;

	if (!k)
		wr_what = "create";
	if (fi) {
		h = calloc(1, sizeof(*h));
		if (!h) {
			fuse_reply_err(req, ENOMEM);
			return;
		}
	}
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 2;	/* our bound for a RELEASE still on its way */
	pthread_mutex_lock(&fs.lock);
again:
	ret = wr_pre();
	p = node_by_ino(parent);
	if (!ret && p && p->kind == NK_SLIST && !k) {	/* a new named stream */
		ret = wr_stream_create(p, name, &n);
		goto made;
	}
	if (!ret)
		p = wr_dir(parent, &ret);
	if (!ret)
		ret = wr_name(name, n16, &units);
	if (!ret)
		ret = wr_space(0);
	if (!ret) {
		/* create with open: the new handle's reasons (036, F-WR-060) */
		wr_ctx(&c, h);
		do {
			if (k && k->dev)
				ret = refs_wns_create_dev(fs.w.tx, &c,
							  p->e.dir_id, n16,
							  units, now, k->dev,
							  &nw);
			else if (k)
				ret = refs_wns_create_rp(fs.w.tx, &c,
							 p->e.dir_id, n16,
							 units, now, k->rp,
							 k->rplen, &nw);
			else
				ret = refs_wns_create(fs.w.tx, &c, p->e.dir_id,
						      n16, units, now, &nw);
		} while (wr_again(ret, &c));
	}
	/*
	 * the name of a file unlinked while open (FR-013): when its last
	 * close is in flight, wait for that RELEASE (the statics are filled
	 * again after the wait: other requests ran meanwhile)
	 */
	if (ret == -EBUSY && !waited &&
	    refs_wpend_lookup(&fs.w.pend, fs.ns->upcase, false, p->e.dir_id,
			      n16, units)) {
		u8 wn[2 * REFS_NS_NAME_MAX];
		u64 wdir = p->e.dir_id;

		memcpy(wn, n16, 2U * units);
		while (!fs.w.poisoned &&
		       refs_wpend_lookup(&fs.w.pend, fs.ns->upcase, false,
					 wdir, wn, units) &&
		       !pthread_cond_timedwait(&pend_done, &fs.lock, &until))
			;
		waited = true;
		goto again;
	}
	if (!ret && !k) {
		touch(p->e.dir_id, n16, units);
		wr_dirty(p);
		wr_new_entry(&e, n16, units, p->e.dir_id, nw.number, false,
			     now);
		n = node_get(&e, p);
		if (n)
			node_new_entry(n, &e, p);
	} else if (!ret) {
		touch(p->e.dir_id, n16, units);
		wr_dirty(p);
	}
	ret = wr_post(ret, 0);
	/* a symlink or special file: its entry from the transaction */
	if (!ret && k) {
		ret = wr_made(k, p->e.dir_id, n16, units, &e);
		n = ret ? NULL : node_get(&e, p);
		if (n) {
			node_new_entry(n, &e, p);
			memset(&n->wsl, 0, sizeof(n->wsl));
			n->wsl_read = 0;
		}
	}
made:
	if (!ret && !n)
		ret = -ENOMEM;
	if (!ret) {
		node_stat(n, &ep.attr);
		ep.ino = n->ino;
		n->nlookup++;
		if (h) {
			h->n = n;
			h->wr = true;
			/* a new file: its one name (refused only on ENOMEM) */
			if (n->kind == NK_REAL && wr_hopen(h))
				refs_log_ratelimited(REFS_LOG_WARN,
						     "refs-fuse: no memory for the open period of a new file");
			n->open++;
			if (n->kind == NK_REAL) {
				fs.nopen++;
				fs.nwopen++;
			}
			wr_list_add(h);
		}
	}
	pthread_mutex_unlock(&fs.lock);
	/* a link record too large, as the kernel's refs_kns_symlink() */
	if (k && k->rp && !k->dev && ret == -E2BIG)
		ret = -ENAMETOOLONG;
	if (ret) {
		free(h);
		fuse_reply_err(req, fuse_err(ret));
		return;
	}
	if (fi) {
		fi->fh = (uintptr_t)h;
		fuse_reply_create(req, &ep, fi);
	} else {
		fuse_reply_entry(req, &ep);
	}
}

static void op_create(fuse_req_t req, fuse_ino_t parent, const char *name,
		      mode_t mode, struct fuse_file_info *fi)
{
	if (!fs.rw)
		fuse_reply_err(req, EROFS);
	else if (!S_ISREG(mode))
		fuse_reply_err(req, EOPNOTSUPP);
	else
		wr_create(req, parent, name, fi, NULL);
}

/*
 * mknod (spec 051 FR-013, spec 018 T012; F-WR-134 R-1, R-3, R-8), as the
 * kernel's refs_kns_mknod(): a FIFO is LX_FIFO, a socket AF_UNIX in
 * Windows' 24-byte form, both without data, on 3.4, 3.7 and 3.14; a
 * character or block device is LX_CHR or LX_BLK with the four LX EAs in
 * the same step (refs_wns_create_dev(): $LXUID and $LXGID the caller's,
 * $LXMOD the mode, $LXDEV the numbers), 3.14 only (the core answers
 * EOPNOTSUPP on 3.4 and 3.7). -o nodev keeps a device node from opening.
 */
static void op_mknod(fuse_req_t req, fuse_ino_t parent, const char *name,
		     mode_t mode, dev_t rdev)
{
	const struct fuse_ctx *fc = fuse_req_ctx(req);
	u8 buf[REFS_WRP_AF_UNIX_LEN];
	struct refs_wns_dev dev = {};
	struct wr_kind k = {};
	u32 blen = 0, tag;
	int ret;

	if (!fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	switch (mode & S_IFMT) {
	case S_IFREG:
		wr_create(req, parent, name, NULL, NULL);
		return;
	case S_IFIFO:
		tag = REFS_TAG_LX_FIFO;
		break;
	case S_IFSOCK:
		tag = REFS_TAG_AF_UNIX;
		break;
	case S_IFCHR:
		tag = REFS_TAG_LX_CHR;
		break;
	case S_IFBLK:
		tag = REFS_TAG_LX_BLK;
		break;
	default:
		fuse_reply_err(req, EOPNOTSUPP);
		return;
	}
	wr_what = "mknod";
	if (tag == REFS_TAG_LX_CHR || tag == REFS_TAG_LX_BLK) {
		dev.tag = tag;
		dev.uid = fc->uid;
		dev.gid = fc->gid;
		dev.mode = mode & (S_IFMT | 07777);
		dev.major = major(rdev);
		dev.minor = minor(rdev);
		k.dev = &dev;
		wr_create(req, parent, name, NULL, &k);
		return;
	}
	ret = refs_wrp_build_special(tag, buf, sizeof(buf), &blen);
	if (ret) {
		fuse_reply_err(req, fuse_err(ret));
		return;
	}
	k.rp = buf;
	k.rplen = blen;
	wr_create(req, parent, name, NULL, &k);
}

static void op_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name,
		     mode_t mode)
{
	static u8 n16[2 * REFS_NS_NAME_MAX];
	struct fuse_entry_param ep = {
		.attr_timeout = ATTR_TIMEOUT, .entry_timeout = ENTRY_TIMEOUT,
	};
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct node *p = NULL, *n = NULL;
	u64 now = fwr_now(), id = 0;
	u16 units = 0;
	int ret;

	wr_what = "mkdir";
	(void)mode;
	pthread_mutex_lock(&fs.lock);
	ret = wr_pre();
	if (!ret)
		p = wr_dir(parent, &ret);
	if (!ret)
		ret = wr_name(name, n16, &units);
	if (!ret)
		ret = wr_space(0);
	if (!ret) {
		wr_ctx(&c, NULL);
		do {
			ret = refs_wns_mkdir(fs.w.tx, &c, &fs.w.ids,
					     p->e.dir_id, n16, units, now, &id);
		} while (wr_again(ret, &c));
	}
	if (!ret) {
		touch(p->e.dir_id, n16, units);
		wr_dirty(p);
		wr_new_entry(&e, n16, units, id, 0, true, now);
		n = node_get(&e, p);
		if (n)
			node_new_entry(n, &e, p);
	}
	ret = wr_post(ret, 0);
	if (!ret && !n)
		ret = -ENOMEM;
	if (!ret) {
		node_stat(n, &ep.attr);
		ep.ino = n->ino;
		n->nlookup++;
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, fuse_err(ret));
	else
		fuse_reply_entry(req, &ep);
}

/*
 * The target of a rename or move over a name it had (F-WR-124), addressed
 * by that name, which names the moved file now: a linked file (a 0x40
 * record) is addressed by another name its record still lists
 * (refs_wns_other_name(); a record changed in the transaction: commit,
 * then again), else the node is gone, without an address. Kept at the
 * replaced name, its writes went into the moved file (fuse-fuzz seed 3758
 * on 3.14: a link's name moved over a name of another linked file).
 * Also a linked file whose name an unlink deleted when the node knew no
 * other name (more than two names: fuse-fuzz seed 4373).
 * Called after wr_post(), with the node already gone and without an
 * address, so a commit's refresh cannot give it the moved file's entry.
 */
static void wr_replaced(struct node *t, u64 dir, const u8 *n16, u16 units)
{
	static u8 other[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	u64 odir = 0;
	u16 ou = 0;
	int ret, tries;

	if (t->e.is_dir)
		return;
	for (tries = 0; tries < 2; tries++) {
		/* the node's entry may predate the link (sub-type 1 then) */
		wr_ctx(&c, NULL);
		ret = refs_wns_other_name(fs.w.tx, &c, t->e.file_number,
					  t->e.dir_id, dir, n16, units, &odir,
					  other, &ou);
		if (ret != -EAGAIN || wr_commit())
			break;
	}
	if (ret)
		return;
	memcpy(t->name16, other, 2U * ou);
	t->e.name = t->name16;
	t->e.name_len = ou;
	t->pdir = odir;
	t->gone = false;
	wr_dirty(t);
}

static int wr_remove(fuse_ino_t parent, const char *name, bool dir)
{
	static u8 n16[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct node *p = NULL, *n = NULL;
	u64 now = fwr_now();
	bool held = false, lost = false;
	u16 units = 0;
	int ret;

	wr_what = "unlink or rmdir";
	ret = wr_pre();
	p = node_by_ino(parent);
	if (!ret && p && p->kind == NK_SLIST)
		return dir ? -ENOTDIR : wr_stream_delete(p, name);
	if (!ret)
		p = wr_dir(parent, &ret);
	if (!ret)
		ret = wr_name(name, n16, &units);
	if (!ret)
		n = wr_child(p, n16, units, &ret);
	if (ret)
		return ret;
	if (n->e.is_dir != dir && !is_link(n)) {
		node_drop(n);
		return dir ? -ENOTDIR : -EISDIR;
	}
	ret = wr_ro_del(n);
	if (ret) {
		node_drop(n);
		return ret;
	}
	wr_ctx(&c, NULL);
	if (dir && n->open && fs.w.usn && fs.w.tx->pc->v->minor == 14) {
		/*
		 * a folder held open and removed: 3.14 writes "Hard link
		 * change | Close" and no later record was seen (H, F-USN-009)
		 */
		ret = -EOPNOTSUPP;
	} else if (!dir && n->open && n->kind == NK_REAL &&
		   refs_wns_hheld(&c, n->dir_id, n->file_number, p->e.dir_id,
				  n16, units)) {
		/*
		 * 3.7 with the journal: a name an open handle was opened
		 * through stays until the last of them closes (F-USN-010)
		 */
		for (;;) {
			wr_ctx(&c, NULL);
			ret = refs_wns_hhide(fs.w.tx, &c, n->dir_id,
					     n->file_number, p->e.dir_id, n16,
					     units, now);
			if (!wr_again(ret, &c))
				break;
		}
		held = !ret;
	} else if (!dir && n->open && n->kind == NK_REAL &&
		   (!refs_wns_hperiods(&c) || n->e.rec.link_count <= 1)) {
		/*
		 * hide now, delete at the last close (FR-013, F-USN-009);
		 * what that delete would refuse is refused now, before any
		 * change (spec 038: a refused delete at the last close
		 * brought the name back)
		 */
		for (;;) {
			wr_ctx(&c, NULL);
			c.usn_open_delete = true;
			c.check_only = true;
			ret = refs_wns_unlink(fs.w.tx, &c, p->e.dir_id, n16,
					      units, now);
			if (!wr_again(ret, &c))
				break;
		}
		wr_ctx(&c, NULL);
		if (!ret && fs.w.usn)
			ret = refs_wns_usn_hide(fs.w.tx, &c, p->e.dir_id, n16,
						units, now);
		if (!ret)
			ret = refs_wpend_add(&fs.w.pend, p->e.dir_id, n16,
					     units, n->dir_id, n->file_number);
		if (!ret)
			n->pending = true;
	} else {
		do {
			refs_wsess_margin_use(&fs.w, true);
			ret = dir ? refs_wns_rmdir(fs.w.tx, &c, p->e.dir_id,
						   n16, units, now) :
				    refs_wns_unlink(fs.w.tx, &c, p->e.dir_id,
						    n16, units, now);
			refs_wsess_margin_use(&fs.w, false);
		} while (wr_again(ret, &c));
	}
	if (!ret) {
		touch(p->e.dir_id, n16, units);
		wr_dirty(p);
		wr_dirty(n);
		if (!n->pending && !held)
			node_name_gone(n, p->e.dir_id, n16, units);
		/*
		 * still addressed by the deleted name: the node is gone, a
		 * program that holds it (an open or current folder, O_PATH)
		 * would change and see what gets the name next. A linked file
		 * has another name the node did not know (it keeps two; a
		 * third link pushed the first out, fuse-fuzz seed 4373), its
		 * record lists it
		 */
		if (!n->pending && !held &&
		    same_name(n->pdir, n->e.name, n->e.name_len,
			      p->e.dir_id, n16, units)) {
			n->e.name_len = 0;
			n->gone = true;
			lost = !dir;
		}
	}
	ret = wr_post(ret, 0);
	if (!ret && lost)
		wr_replaced(n, p->e.dir_id, n16, units);
	node_drop(n);
	return ret;
}

static void op_unlink(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	int ret;

	pthread_mutex_lock(&fs.lock);
	ret = wr_remove(parent, name, false);
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, ret ? fuse_err(ret) : 0);
}

static void op_rmdir(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	int ret;

	pthread_mutex_lock(&fs.lock);
	ret = wr_remove(parent, name, true);
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, ret ? fuse_err(ret) : 0);
}

/*
 * symlink (spec 051 FR-011, FR-012, spec 018 T012; F-WR-134), as the
 * kernel's refs_kns_symlink() (owner decision O-1): a relative target that
 * fits Windows' name rules is a Windows symbolic link in the form `mklink`
 * writes (refs_wrp_build_win_link()), every other target LX_SYMLINK
 * (refs_wrp_build_lx_link()). Always a file link. 3.4, 3.7 and 3.14 only;
 * an LX_SYMLINK whose record would need a second level on 3.4 and 3.7
 * answers ENAMETOOLONG.
 */
static void op_symlink(fuse_req_t req, const char *link, fuse_ino_t parent,
		       const char *name)
{
	size_t len = strlen(link);
	struct wr_kind k = {};
	u32 blen = 0, tag;
	u8 *buf;
	int ret;

	if (!fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	if (!len) {
		fuse_reply_err(req, ENOENT);
		return;
	}
	if (len > REFS_WRP_LX_TARGET_MAX) {
		fuse_reply_err(req, ENAMETOOLONG);
		return;
	}
	tag = refs_wrp_link_form((const u8 *)link, len);
	if (!tag) {
		fuse_reply_err(req, EINVAL);
		return;
	}
	buf = malloc(REFS_WRP_MAX);
	if (!buf) {
		fuse_reply_err(req, ENOMEM);
		return;
	}
	if (tag == REFS_TAG_SYMLINK)
		ret = refs_wrp_build_win_link((const u8 *)link, len, buf,
					      REFS_WRP_MAX, &blen);
	else
		ret = refs_wrp_build_lx_link((const u8 *)link, len, buf,
					     REFS_WRP_MAX, &blen);
	if (ret) {
		free(buf);
		fuse_reply_err(req, ret == -E2BIG ? ENAMETOOLONG :
				    fuse_err(ret));
		return;
	}
	wr_what = "symlink";
	k.rp = buf;
	k.rplen = blen;
	wr_create(req, parent, name, NULL, &k);
	free(buf);
}

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE	1
#endif

/*
 * A file moved to another folder: on 3.4 its identity becomes its
 * original file ID (F-REC-023, refs_entry_id()), so the node is keyed
 * anew from the transaction's view of the new name; else a lookup of the
 * new name made a second node for the file and the first one kept the old
 * address (fuse-fuzz seed 60340: a second move, then reads by the kernel's
 * inode answered ENOENT). Called after wr_post(), which marks the
 * transaction changed (a move run again after an -EAGAIN commit was not
 * in the view before: seed 3870). A record the view cannot read commits
 * first and the node takes its entry from the commit. 3.7 and 3.14 keep
 * the identity (the record stays, F-WR-045 s5).
 */
static void wr_moved(struct node *n, u64 dir, const u8 *n16, u16 units)
{
	static u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	bool changed;

	if (!wr_view(dir, n16, units, &e, stored, &changed) && !e.rec_err) {
		node_rekey(n, &e);
		return;
	}
	if (!wr_commit())
		node_refresh(n);
}

static void op_rename(fuse_req_t req, fuse_ino_t parent, const char *name,
		      fuse_ino_t newparent, const char *newname,
		      unsigned int flags)
{
	static u8 o16[2 * REFS_NS_NAME_MAX], n16[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct node *p = NULL, *np = NULL, *n = NULL, *t = NULL;
	u16 ou = 0, nu = 0;
	u64 now = fwr_now();
	bool moved = false, treplaced = false, waited = false;
	struct timespec until;
	int ret, tret;

	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_nsec += 500000000;	/* a target that stays open: EBUSY */
	if (until.tv_nsec >= 1000000000) {
		until.tv_nsec -= 1000000000;
		until.tv_sec++;
	}
	pthread_mutex_lock(&fs.lock);
again:
	wr_what = "rename";
	ret = wr_pre();
	/* RENAME_EXCHANGE, RENAME_WHITEOUT: not supported (034 refuses) */
	if (!ret && (flags & ~RENAME_NOREPLACE))
		ret = -EINVAL;
	if (!ret)
		p = wr_dir(parent, &ret);
	if (!ret)
		np = wr_dir(newparent, &ret);
	if (!ret)
		ret = wr_name(name, o16, &ou);
	if (!ret)
		ret = wr_name(newname, n16, &nu);
	if (!ret)
		n = wr_child(p, o16, ou, &ret);
	if (!ret) {
		t = wr_child(np, n16, nu, &tret);
		if (t == n)
			t = NULL;	/* a case change of the same name */
		if (t && (flags & RENAME_NOREPLACE))
			ret = -EEXIST;
		if (!t && tret != -ENOENT && tret)
			ret = tret;
	}
	/* the source may be read-only, a replaced target not (F-WR-120) */
	if (!ret)
		ret = wr_ro_del(t);
	if (!ret) {
		wr_ctx(&c, NULL);
		do {
			refs_wsess_margin_use(&fs.w, true);
			ret = p == np ?
			      refs_wns_rename(fs.w.tx, &c, p->e.dir_id, o16, ou,
					      n16, nu, now) :
			      refs_wns_move(fs.w.tx, &c, p->e.dir_id, o16, ou,
					    np->e.dir_id, n16, nu, now);
			refs_wsess_margin_use(&fs.w, false);
		} while (wr_again(ret, &c));
	}
	/*
	 * the target is open: its last close may be in flight, wait for that
	 * RELEASE and start again (other requests ran meanwhile, so no node
	 * from before the wait is used after it)
	 */
	if (ret == -EBUSY && !waited && t && t->open) {
		fuse_ino_t ino = t->ino;

		node_drop(n);
		n = NULL;
		while (!fs.w.poisoned && t && t->open &&
		       !pthread_cond_timedwait(&last_close, &fs.lock, &until))
			t = node_by_ino(ino);
		t = NULL;
		waited = true;
		goto again;
	}
	if (!ret) {
		touch(p->e.dir_id, o16, ou);
		touch(np->e.dir_id, n16, nu);
		wr_dirty(p);
		wr_dirty(np);
		wr_dirty(n);	/* refreshed under its old name first */
		if (n->alt_len && same_name(n->alt_pdir, n->alt_name,
					    n->alt_len, p->e.dir_id, o16, ou) &&
		    !same_name(n->pdir, n->e.name, n->e.name_len,
			       p->e.dir_id, o16, ou)) {
			/* its second name was renamed: the address stays */
			node_set_alt(n, np->e.dir_id, n16, nu);
			goto renamed;
		}
		memcpy(n->name16, n16, 2U * nu);
		n->e.name = n->name16;
		n->e.name_len = nu;
		n->pdir = np->e.dir_id;
		n->parent = np->ino;
		n->gone = false;
		moved = p != np && !n->e.is_dir;
renamed:
		if (t) {
			/*
			 * the replaced name names the moved file now (F-WR-124):
			 * the target's node keeps another name it knows, else
			 * it is gone (a lookup through another name finds it
			 * again); a refresh by the old address would take the
			 * moved file's entry
			 */
			if (!t->alt_len && same_name(t->pdir, t->e.name,
						     t->e.name_len,
						     np->e.dir_id, n16, nu)) {
				t->e.name_len = 0;
				t->gone = true;
				treplaced = true;
			} else {
				node_name_gone(t, np->e.dir_id, n16, nu);
			}
			wr_dirty(t);
		}
	}
	ret = wr_post(ret, 0);
	/* after wr_post(): the move is in the transaction's view */
	if (!ret && treplaced)
		wr_replaced(t, np->e.dir_id, n16, nu);
	if (!ret && moved)
		wr_moved(n, np->e.dir_id, n16, nu);
	if (t)
		node_drop(t);
	if (n)
		node_drop(n);
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, ret ? fuse_err(ret) : 0);
}

static void op_link(fuse_req_t req, fuse_ino_t ino, fuse_ino_t newparent,
		    const char *newname)
{
	static u8 n16[2 * REFS_NS_NAME_MAX];
	struct fuse_entry_param ep = {
		.attr_timeout = ATTR_TIMEOUT, .entry_timeout = ENTRY_TIMEOUT,
	};
	struct refs_wns_ctx c;
	struct node *n = NULL, *np = NULL;
	u64 now = fwr_now();
	u16 nu = 0;
	int ret;

	wr_what = "link";
	pthread_mutex_lock(&fs.lock);
	ret = wr_pre();
	if (!ret)
		n = wr_node(ino, &ret);
	if (!ret)
		np = wr_dir(newparent, &ret);
	if (!ret)
		ret = wr_name(newname, n16, &nu);
	if (!ret && n->e.is_dir)
		ret = -EPERM;
	if (!ret)
		ret = wr_space(0);
	if (!ret) {
		wr_ctx(&c, NULL);
		do {
			ret = refs_wns_link(fs.w.tx, &c, n->pdir, n->e.name,
					    n->e.name_len, np->e.dir_id, n16,
					    nu, now);
		} while (wr_again(ret, &c));
	}
	if (!ret) {
		touch(np->e.dir_id, n16, nu);
		wr_dirty(np);
		wr_dirty(n);
		n->e.rec.link_count = (n->e.rec.link_count ?
				       n->e.rec.link_count : 1) + 1;
		node_set_alt(n, n->pdir, n->e.name, n->e.name_len);
		memcpy(n->name16, n16, 2U * nu);
		n->e.name = n->name16;
		n->e.name_len = nu;
		n->pdir = np->e.dir_id;
	}
	ret = wr_post(ret, 0);
	if (!ret) {
		node_stat(n, &ep.attr);
		ep.ino = n->ino;
		n->nlookup++;
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, fuse_err(ret));
	else
		fuse_reply_entry(req, &ep);
}

static void op_write(fuse_req_t req, fuse_ino_t ino, const char *buf,
		     size_t size, off_t off, struct fuse_file_info *fi)
{
	struct fileh *h = (struct fileh *)(uintptr_t)fi->fh;
	struct refs_wns_ctx c;
	struct node *n;
	u64 now = fwr_now();
	int ret;

	wr_what = "write";
	(void)ino;
	if (!fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	n = h->n;
	ret = wr_pre();
	if (!ret && n->stale)
		node_refresh(n);
	if (!ret)
		ret = wr_ro(n);
	if (!ret && n->kind == NK_SFILE) {
		ret = off < 0 ? -EINVAL : size ?
		      wr_stream_change(n, buf, size, off, false) : 0;
		goto out;
	}
	if (!ret && (n->kind != NK_REAL || n->e.is_dir))
		ret = -EOPNOTSUPP;
	if (!ret && n->stale)
		node_refresh(n);
	if (!ret && (off < 0 || size > 0x7FFFFFFF))
		ret = -EINVAL;
	if (!ret)
		ret = wr_space_file(n, (u64)off + size, size);
	if (!ret && size) {
		wr_ctx(&c, h);
		do {
			ret = refs_wns_write(fs.w.tx, &c, n->pdir, n->e.name,
					     n->e.name_len, off, (const u8 *)buf,
					     size, now);
		} while (wr_again(ret, &c));
		if (!ret) {
			wr_dirty(n);
			if ((u64)off + size > n->e.rec.size)
				n->e.rec.size = (u64)off + size;
			n->e.rec.t.write = now;
			n->e.rec.t.change = now;
		}
		ret = wr_post(ret, size);
	}
out:
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, fuse_err(ret));
	else
		fuse_reply_write(req, size);
}

/*
 * The size of file @n through handle @h (NULL: no handle), as a setattr
 * and an open with O_TRUNC change it; the handle's journal reasons
 * (F-WR-032, F-USN-010). The caller checked the read-only attribute.
 */
static int wr_setsize(struct node *n, struct fileh *h, u64 size, u64 now)
{
	struct refs_wns_ctx c;
	int ret = 0;

	if (size > n->e.rec.size)
		ret = wr_space_file(n, size, 0);
	if (ret)
		return ret;
	wr_ctx(&c, h);
	do {
		refs_wsess_margin_use(&fs.w, size < n->e.rec.size);
		ret = refs_wns_setsize(fs.w.tx, &c, n->pdir, n->e.name,
				       n->e.name_len, size, now);
		refs_wsess_margin_use(&fs.w, false);
	} while (wr_again(ret, &c));
	if (!ret) {
		wr_dirty(n);
		n->e.rec.size = size;
		n->e.rec.t.write = now;
		n->e.rec.t.change = now;
	}
	return wr_post(ret, 0);
}

/*
 * WSL's values of @n after the EA changes @ops (as refs_ea_wsl() reads
 * them: names without case, 4 bytes, 8 for $LXDEV; another length or a
 * removal leaves the value out)
 */
static void wsl_apply(struct node *n, const struct refs_wea_op *ops, u32 cnt)
{
	static const struct {
		const char *name;
		unsigned int bit;
	} f[] = {
		{ "$LXUID", REFS_WSL_UID }, { "$LXGID", REFS_WSL_GID },
		{ "$LXMOD", REFS_WSL_MODE }, { "$LXDEV", REFS_WSL_DEV },
	};
	struct refs_ea_wsl *w = &n->wsl;
	u32 i, k;

	for (i = 0; i < cnt; i++) {
		for (k = 0; k < ARRAY_SIZE(f); k++) {
			const struct refs_wea_op *o = &ops[i];
			u32 len = f[k].bit == REFS_WSL_DEV ? 8 : 4;

			if (o->nlen != 6 ||
			    strncasecmp((const char *)o->name, f[k].name, 6))
				continue;
			w->have &= ~f[k].bit;
			if (!o->val || o->vlen != len)
				continue;
			w->have |= f[k].bit;
			switch (f[k].bit) {
			case REFS_WSL_UID:
				w->uid = refs_le32(o->val);
				break;
			case REFS_WSL_GID:
				w->gid = refs_le32(o->val);
				break;
			case REFS_WSL_MODE:
				w->mode = refs_le32(o->val);
				break;
			default:
				w->dev_major = refs_le32(o->val);
				w->dev_minor = refs_le32(o->val + 4);
				break;
			}
		}
	}
}

/*
 * -o wsl: before @n's WSL values are first read in a handler, its
 * uncommitted changes are committed (the reader sees EAs as of the last
 * commit)
 */
static void wsl_ready(struct node *n)
{
	if (fs.rw && fs.o.wsl && n && n->kind == NK_REAL && !n->wsl_read)
		wr_sync(n);
}

/*
 * EA changes of node @n in one core call (spec 050 FR-018). With -o wsl
 * the node's WSL values are kept here: the reader sees the changed EAs
 * only after a commit, and a stat in between (the setattr reply) showed
 * the old mode and owner. They are loaded first, after a commit when the
 * node has uncommitted changes (wr_sync()).
 */
static int wr_ea_ops(struct node *n, const struct refs_wea_op *ops, u32 cnt,
		     u64 bytes)
{
	struct refs_wns_ctx c;
	struct stat st;
	int ret = wr_space(bytes);

	if (ret)
		return ret;
	if (fs.o.wsl && !n->wsl_read) {
		wsl_ready(n);
		node_wsl(n, &st);
	}
	wr_ctx(&c, NULL);
	do {
		ret = refs_wns_ea_set(fs.w.tx, &c, n->pdir, n->e.name,
				      n->e.name_len, ops, cnt, fwr_now());
	} while (wr_again(ret, &c));
	if (!ret) {
		wr_dirty(n);
		if (fs.o.wsl)
			wsl_apply(n, ops, cnt);
	}
	return wr_post(ret, 0);
}

/*
 * system.refs_ea.<NAME> (spec 050 T013, FR-004, FR-005): set, change or
 * (@value NULL) remove an EA; only the owner or root (CAP_FOWNER: the
 * system. namespace leaves the check to the file system)
 */
static int wr_ea(fuse_req_t req, struct node *n, const char *ea,
		 const char *value, size_t size, int flags)
{
	const struct fuse_ctx *fc = fuse_req_ctx(req);
	struct refs_wea_op op = {
		.name = (const u8 *)ea, .nlen = strlen(ea),
		.val = (const u8 *)value, .vlen = value ? size : 0,
		.xflags = value ? flags & (XATTR_CREATE | XATTR_REPLACE) : 0,
	};
	struct stat st;

	wsl_ready(n);
	node_stat(n, &st);
	if (fc->uid && fc->uid != st.st_uid)
		return -EPERM;
	if (value && size > REFS_WEA_VAL_MAX)
		return -E2BIG;
	return wr_ea_ops(n, &op, 1, op.vlen);
}

/* -o wsl on 3.14 (spec 050 FR-019): chmod and chown write WSL's EAs */
static bool wr_wsl(const struct node *n)
{
	const struct refs_wpolicy_feat *fp;

	return fs.o.wsl && n->kind == NK_REAL &&
	       !is_link(n) && n->ino != FUSE_ROOT_ID &&
	       !refs_wpolicy_feat_get(refs_wver_key(&fs.vol->vbr), &fp) && fp->ea_wsl;
}

/* $LXMOD (the full st_mode), then $LXUID and $LXGID, as F-WR-080 */
static int wr_wsl_set(struct node *n, const struct stat *st,
		      const struct stat *attr, int to_set)
{
	struct refs_wea_op ops[3];
	u8 v[3][4];
	u32 cnt = 0, i;

	if ((to_set & FUSE_SET_ATTR_MODE) &&
	    (attr->st_mode & 07777) != (st->st_mode & 07777)) {
		refs_put_le32(v[cnt], (st->st_mode & S_IFMT) |
			      (attr->st_mode & 07777));
		ops[cnt++] = (struct refs_wea_op){ .name = (const u8 *)"$LXMOD",
						   .nlen = 6 };
	}
	if ((to_set & FUSE_SET_ATTR_UID) && attr->st_uid != st->st_uid) {
		refs_put_le32(v[cnt], attr->st_uid);
		ops[cnt++] = (struct refs_wea_op){ .name = (const u8 *)"$LXUID",
						   .nlen = 6 };
	}
	if ((to_set & FUSE_SET_ATTR_GID) && attr->st_gid != st->st_gid) {
		refs_put_le32(v[cnt], attr->st_gid);
		ops[cnt++] = (struct refs_wea_op){ .name = (const u8 *)"$LXGID",
						   .nlen = 6 };
	}
	for (i = 0; i < cnt; i++) {
		ops[i].val = v[i];
		ops[i].vlen = 4;
	}
	return cnt ? wr_ea_ops(n, ops, cnt, 0) : 0;
}

/*
 * Size, then times, then the mode's read-only bit; owners never change
 * (with -o wsl on 3.14: mode and owners into WSL's EAs, spec 050 FR-019)
 */
static void op_setattr(fuse_req_t req, fuse_ino_t ino, struct stat *attr,
		       int to_set, struct fuse_file_info *fi)
{
	struct fileh *h = fi ? (struct fileh *)(uintptr_t)fi->fh : NULL;
	struct refs_wns_ctx c;
	struct stat st;
	struct node *n = NULL;
	u64 now = fwr_now(), wt = 0, at = 0;
	bool wsl = false;
	u32 nattr = 0;
	int ret;

	wr_what = "setattr";
	if (!fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	ret = wr_pre();
	n = node_by_ino(ino);
	if (!ret && n && n->kind == NK_SFILE) {
		/* a stream file: its size; times are the owner's (spec 009) */
		node_stat(n, &st);
		if (to_set & (FUSE_SET_ATTR_MODE | FUSE_SET_ATTR_UID |
			      FUSE_SET_ATTR_GID))
			ret = -EPERM;
		if (!ret && (to_set & FUSE_SET_ATTR_SIZE))
			ret = wr_ro(n);
		if (!ret && (to_set & FUSE_SET_ATTR_SIZE))
			ret = attr->st_size < 0 ? -EINVAL :
			      wr_stream_change(n, NULL, 0, attr->st_size, true);
		goto out;
	}
	n = NULL;
	if (!ret)
		n = wr_node(ino, &ret);
	if (ret == -EPERM && !(to_set & (FUSE_SET_ATTR_SIZE |
					 FUSE_SET_ATTR_MODE)))
		ret = 0;	/* the root: owners and times as shown */
	if (ret)
		goto out;
	if (!n)
		n = node_by_ino(ino);
	wsl_ready(n);
	node_stat(n, &st);
	wsl = wr_wsl(n);
	/* the checks that refuse come first (FR-007, FR-014) */
	/* with wsl the kernel checked chown (default_permissions) */
	if (!wsl && (to_set & (FUSE_SET_ATTR_UID | FUSE_SET_ATTR_GID)))
		ret = refs_wns_chown_ok(st.st_uid, st.st_gid,
					to_set & FUSE_SET_ATTR_UID ?
					attr->st_uid : st.st_uid,
					to_set & FUSE_SET_ATTR_GID ?
					attr->st_gid : st.st_gid);
	nattr = n->e.rec.attributes;
	if (!ret && !wsl && (to_set & FUSE_SET_ATTR_MODE))
		ret = refs_wns_chmod_attr(n->e.is_dir, n->e.rec.attributes,
					  st.st_mode & 07777,
					  attr->st_mode & 07777, &nattr);
	if (!ret && (to_set & FUSE_SET_ATTR_SIZE) && n->e.is_dir)
		ret = -EISDIR;
	if (!ret && (to_set & (FUSE_SET_ATTR_SIZE | FUSE_SET_ATTR_ATIME |
			       FUSE_SET_ATTR_MTIME)))
		ret = wr_ro(n);
	if (ret || n->ino == FUSE_ROOT_ID)
		goto out;
	wr_ctx(&c, h);
	if (to_set & FUSE_SET_ATTR_SIZE) {
		ret = attr->st_size < 0 ? -EINVAL :
		      wr_setsize(n, h, attr->st_size, now);
		if (ret)
			goto out;
	}
	if (to_set & (FUSE_SET_ATTR_ATIME | FUSE_SET_ATTR_MTIME)) {
		at = to_set & FUSE_SET_ATTR_ATIME_NOW ? now :
		     ts_ft(&attr->st_atim);
		wt = to_set & FUSE_SET_ATTR_MTIME_NOW ? now :
		     ts_ft(&attr->st_mtim);
		do {
			ret = refs_wns_settimes(fs.w.tx, &c, n->pdir,
						n->e.name, n->e.name_len, NULL,
						to_set & FUSE_SET_ATTR_MTIME ?
						&wt : NULL,
						to_set & FUSE_SET_ATTR_ATIME ?
						&at : NULL, now);
		} while (wr_again(ret, &c));
		if (!ret) {
			wr_dirty(n);
			if (to_set & FUSE_SET_ATTR_MTIME)
				n->e.rec.t.write = wt;
			if (to_set & FUSE_SET_ATTR_ATIME)
				n->e.rec.t.access = at;
			n->e.rec.t.change = now;
		}
		ret = wr_post(ret, 0);
		if (ret)
			goto out;
	}
	if ((to_set & FUSE_SET_ATTR_MODE) && nattr != n->e.rec.attributes) {
		do {
			ret = refs_wns_setattr(fs.w.tx, &c, n->pdir, n->e.name,
					       n->e.name_len, nattr, now);
		} while (wr_again(ret, &c));
		if (!ret) {
			wr_dirty(n);
			n->e.rec.attributes = nattr;
			n->e.rec.t.change = now;
		}
		ret = wr_post(ret, 0);
	}
	if (!ret && wsl)
		ret = wr_wsl_set(n, &st, attr, to_set);
out:
	if (!ret && n)
		node_stat(n, &st);
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, fuse_err(ret));
	else
		fuse_reply_attr(req, &st, ATTR_TIMEOUT);
}

static void op_fsync(fuse_req_t req, fuse_ino_t ino, int datasync,
		     struct fuse_file_info *fi)
{
	int ret = 0;

	(void)ino; (void)datasync; (void)fi;
	if (fs.rw) {
		pthread_mutex_lock(&fs.lock);
		ret = wr_commit();	/* commit, flush after the checkpoint */
		pthread_mutex_unlock(&fs.lock);
	}
	fuse_reply_err(req, ret ? EIO : 0);
}

/* user.<stream> (spec 009) and the attribute xattrs (FR-012) */
/*
 * system.refs_reparse (spec 051 T011, FR-010): change (@value) or remove
 * the reparse point of @n through the core (refs_wns_reparse_set()). The
 * caller's capabilities are not visible here, so only uid 0 may; links and
 * junctions keep their own interfaces. XATTR_CREATE takes only an entry
 * without a reparse point, XATTR_REPLACE only one with. A new reparse point
 * (F-WR-134 R-1, R-9) may change the Linux type of a file (a regular file
 * turning into a FIFO, socket, device or LX symlink): unlike the kernel
 * driver, refs-fuse lets it, as the next lookup gives the new type and the
 * FUSE module replaces an inode whose type changed.
 */
static int wr_reparse(fuse_req_t req, struct node *n, const char *value,
		      size_t size, int flags)
{
	const struct fuse_ctx *fc = fuse_req_ctx(req);
	struct refs_wns_ctx c;
	int ret;

	if (fc->uid)
		return -EPERM;
	if (n->kind != NK_REAL || is_link(n))
		return -EOPNOTSUPP;
	if (value && size > REFS_WRP_MAX)
		return -E2BIG;
	wr_sync(n);
	if ((flags & XATTR_CREATE) && refs_entry_tag(&n->e))
		return -EEXIST;
	if ((flags & XATTR_REPLACE) && !refs_entry_tag(&n->e))
		return -ENODATA;
	ret = wr_space(value ? size : 0);
	if (ret)
		return ret;
	wr_ctx(&c, NULL);
	do {
		ret = refs_wns_reparse_set(fs.w.tx, &c, n->pdir, n->e.name,
					   n->e.name_len, (const u8 *)value,
					   value ? size : 0, fwr_now());
	} while (wr_again(ret, &c));
	if (!ret)
		wr_dirty(n);
	return wr_post(ret, 0);
}

/*
 * system.refs_integrity (2.4, F-WR-075): "1" turns the integrity streams
 * of a regular file on, "0" off, through the core (refs_wns_integrity());
 * only uid 0 (the caller's capabilities are not visible here). Folders are
 * refused (not built).
 */
static int wr_integrity(fuse_req_t req, struct node *n, const char *value,
			size_t size)
{
	const struct fuse_ctx *fc = fuse_req_ctx(req);
	struct refs_wns_ctx c;
	int ret;

	if (fc->uid)
		return -EPERM;
	if (!value || size != 1 || (value[0] != '0' && value[0] != '1'))
		return -EINVAL;
	if (n->kind != NK_REAL || is_link(n) || n->e.is_dir)
		return -EOPNOTSUPP;
	wr_sync(n);
	wr_ctx(&c, NULL);
	do {
		ret = refs_wns_integrity(fs.w.tx, &c, n->pdir, n->e.name,
					 n->e.name_len, value[0] == '1',
					 fwr_now());
	} while (wr_again(ret, &c));
	if (!ret) {
		wr_dirty(n);
		if (value[0] == '1')
			n->e.rec.attributes |= FWR_ATTR_INTEGRITY;
		else
			n->e.rec.attributes &= ~(u32)FWR_ATTR_INTEGRITY;
	}
	return wr_post(ret, 0);
}

static void op_setxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
			const char *value, size_t size, int flags)
{
	static u8 sn16[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct node *n = NULL;
	u64 now = fwr_now();
	u16 su = 0;
	int ret, a = refs_map_attrib_of(name);

	wr_what = "setxattr";
	if (!fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	ret = wr_pre();
	if (!ret)
		n = wr_node(ino, &ret);
	if (ret)
		goto out;
	wr_ctx(&c, NULL);
	if (a >= 0) {
		u32 v;

		if (size != (a == REFS_MAP_DOS ? 1U : 4U)) {
			ret = -EINVAL;
			goto out;
		}
		if (a == REFS_MAP_DOS)
			v = (n->e.rec.attributes & ~0xFFU) | (u8)value[0];
		else if (a == REFS_MAP_NTFS)
			memcpy(&v, value, 4);
		else
			v = (u32)(u8)value[0] << 24 | (u32)(u8)value[1] << 16 |
			    (u32)(u8)value[2] << 8 | (u8)value[3];
		do {
			ret = refs_wns_setattr(fs.w.tx, &c, n->pdir, n->e.name,
					       n->e.name_len, v, now);
		} while (wr_again(ret, &c));
		if (!ret) {
			wr_dirty(n);
			n->e.rec.attributes = v;
		}
		ret = wr_post(ret, 0);
		goto out;
	}
	if (!strncmp(name, REFS_EA_XATTR_SYSTEM,
		     sizeof(REFS_EA_XATTR_SYSTEM) - 1)) {
		ret = wr_ea(req, n, name + sizeof(REFS_EA_XATTR_SYSTEM) - 1,
			    value, size, flags);
		goto out;
	}
	if (!strcmp(name, "system.refs_reparse")) {
		ret = wr_reparse(req, n, value ? value : "", size, flags);
		goto out;
	}
	if (!strcmp(name, "system.refs_integrity")) {
		ret = wr_integrity(req, n, value, size);
		goto out;
	}
	if (strncmp(name, REFS_MAP_XATTR_PREFIX,
		    sizeof(REFS_MAP_XATTR_PREFIX) - 1) ||
	    fs.mode == REFS_MAP_NONE) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	ret = wr_name(name + sizeof(REFS_MAP_XATTR_PREFIX) - 1, sn16, &su);
	if (!ret)
		ret = wr_ro(n);
	if (!ret && (flags & (XATTR_CREATE | XATTR_REPLACE))) {
		struct sfind f;
		int fr;

		wr_sync(n);
		fr = find_stream(&n->e, name + sizeof(REFS_MAP_XATTR_PREFIX) -
				 1, false, &f);
		if ((flags & XATTR_CREATE) && !fr)
			ret = -EEXIST;
		else if ((flags & XATTR_REPLACE) && fr == -ENOENT)
			ret = -ENODATA;
	}
	if (!ret && size > REFS_MAP_XATTR_MAX)
		ret = -E2BIG;
	if (!ret)
		ret = wr_space(size);
	if (!ret) {
		do {
			ret = refs_wns_stream_write(fs.w.tx, &c, n->pdir,
						    n->e.name, n->e.name_len,
						    sn16, su, (const u8 *)value,
						    size, now);
		} while (wr_again(ret, &c));
		if (!ret)
			wr_dirty(n);
		ret = wr_post(ret, size);
	}
out:
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, ret ? fuse_err(ret) : 0);
}

static void op_removexattr(fuse_req_t req, fuse_ino_t ino, const char *name)
{
	static u8 sn16[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct node *n = NULL;
	u64 now = fwr_now();
	u16 su = 0;
	int ret;

	wr_what = "removexattr";
	if (!fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	ret = wr_pre();
	if (!ret)
		n = wr_node(ino, &ret);
	if (!ret && !strncmp(name, REFS_EA_XATTR_SYSTEM,
			     sizeof(REFS_EA_XATTR_SYSTEM) - 1)) {
		ret = wr_ea(req, n, name + sizeof(REFS_EA_XATTR_SYSTEM) - 1,
			    NULL, 0, 0);
		goto out;
	}
	if (!ret && !strcmp(name, "system.refs_reparse")) {
		ret = wr_reparse(req, n, NULL, 0, 0);
		goto out;
	}
	if (!ret && (strncmp(name, REFS_MAP_XATTR_PREFIX,
			     sizeof(REFS_MAP_XATTR_PREFIX) - 1) ||
		     fs.mode == REFS_MAP_NONE))
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = wr_name(name + sizeof(REFS_MAP_XATTR_PREFIX) - 1, sn16,
			      &su);
	if (!ret)
		ret = wr_ro(n);
	if (!ret) {
		wr_ctx(&c, NULL);
		do {
			ret = refs_wns_stream_delete(fs.w.tx, &c, n->pdir,
						     n->e.name, n->e.name_len,
						     sn16, su, now);
		} while (wr_again(ret, &c));
		if (!ret)
			wr_dirty(n);
		ret = wr_post(ret, 0);
		if (ret == -ENOENT)
			ret = -ENODATA;
	}
out:
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, ret ? fuse_err(ret) : 0);
}

/*
 * Mode 0 past the end; PUNCH_HOLE with KEEP_SIZE and ZERO_RANGE through
 * the core's refs_wns_punch() (spec 052 FR-009, F-FEAT-073 S-4: files with
 * stream snapshots, in the forms Windows writes; 2.4: every uncompressed
 * file, F-WR-135: a sparse file gets a hole, a file that is not sparse
 * keeps its clusters as unwritten rows, both read as zeros, the size
 * stays); ZERO_RANGE without KEEP_SIZE then grows the size as mode 0; the
 * rest: not built (035)
 */
static void op_fallocate(fuse_req_t req, fuse_ino_t ino, int mode,
			 off_t offset, off_t length, struct fuse_file_info *fi)
{
	struct fileh *h = (struct fileh *)(uintptr_t)fi->fh;
	struct refs_wns_ctx c;
	struct node *n;
	u64 now = fwr_now(), end;
	int ret;

	wr_what = "fallocate";
	(void)ino;
	if (!fs.rw) {
		fuse_reply_err(req, EROFS);
		return;
	}
	if (mode && mode != (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE) &&
	    mode != FALLOC_FL_ZERO_RANGE &&
	    mode != (FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE)) {
		fuse_reply_err(req, EOPNOTSUPP);
		return;
	}
	if (offset < 0 || length <= 0) {
		fuse_reply_err(req, EINVAL);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	n = h->n;
	ret = wr_pre();
	if (!ret && (n->kind != NK_REAL || n->e.is_dir))
		ret = -EOPNOTSUPP;
	if (!ret && n->stale)
		node_refresh(n);
	if (!ret)
		ret = wr_ro(n);
	end = (u64)offset + (u64)length;
	if (!ret && mode && (u64)offset < n->e.rec.size) {
		wr_ctx(&c, h);
		do {
			ret = refs_wns_punch(fs.w.tx, &c, n->pdir, n->e.name,
					     n->e.name_len, (u64)offset,
					     (u64)length, now);
		} while (wr_again(ret, &c));
		if (!ret)
			wr_dirty(n);
		ret = wr_post(ret, 0);
	}
	if (ret || (mode && mode != FALLOC_FL_ZERO_RANGE)) {
		pthread_mutex_unlock(&fs.lock);
		fuse_reply_err(req, ret ? fuse_err(ret) : 0);
		return;
	}
	if (!ret && end > n->e.rec.size)
		ret = wr_space_file(n, end, 0);
	if (!ret && end > n->e.rec.size) {
		wr_ctx(&c, h);
		do {
			ret = refs_wns_setsize(fs.w.tx, &c, n->pdir, n->e.name,
					       n->e.name_len, end, now);
		} while (wr_again(ret, &c));
		if (!ret) {
			wr_dirty(n);
			n->e.rec.size = end;
		}
		ret = wr_post(ret, 0);
	}
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_err(req, ret ? fuse_err(ret) : 0);
}

/*
 * The commit= timer (FR-008): pending changes commit within commit=
 * seconds. While a file is open for writing the timer waits, up to four
 * intervals: a file written and closed within that time is committed
 * whole (the kernel splits one write(2) into several FUSE requests, a
 * commit between them would keep half of it). Our own choice.
 */
static void *committer(void *arg)
{
	struct timespec ts, now;
	time_t since = 0;

	(void)arg;
	pthread_mutex_lock(&fs.lock);
	while (!fs.stop) {
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += 1;
		pthread_cond_timedwait(&fs.wake, &fs.lock, &ts);
		if (fs.stop)
			break;
		if (!fs.w.changed) {
			since = 0;
			continue;
		}
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (!since)
			since = now.tv_sec;
		if (now.tv_sec - since >= (time_t)fs.w.commit_s &&
		    (!fs.nwopen ||
		     now.tv_sec - since >= 4 * (time_t)fs.w.commit_s)) {
			wr_commit();
			since = 0;
		}
	}
	pthread_mutex_unlock(&fs.lock);
	return NULL;
}

/* ---------- xattrs (spec 009 FR-002, FR-010, FR-011) ---------- */

/* Reparse data other than a link: shown raw as system.refs_reparse */
static bool has_raw_reparse(const struct node *n)
{
	return n->kind == NK_REAL && tag_of(&n->e) && !is_link(n);
}

/* The whole stream @f of @e (at most REFS_MAP_XATTR_MAX bytes) */
static int read_small(const struct refs_entry *e, const struct sfind *f,
		      u8 **out)
{
	u8 *buf = malloc(f->size ? f->size : 1);
	struct refs_stream *s;
	u32 done = 0;
	int ret;

	if (!buf)
		return -ENOMEM;
	ret = refs_stream_open(fs.ns, e, REFS_S_NAMED, f->name16, f->units, &s);
	if (!ret) {
		ret = refs_stream_read(s, 0, buf, f->size, &done);
		refs_stream_close(s);
	}
	if (!ret && done != f->size)
		ret = -EIO;
	if (ret) {
		free(buf);
		return ret;
	}
	*out = buf;
	return 0;
}

/* A node whose data a marker walk can read (spec 090): files and streams */
static bool has_markers(const struct node *n)
{
	if (n->kind == NK_SFILE || n->kind == NK_SNAPFILE)
		return true;
	return n->kind == NK_REAL && !n->e.is_dir && !is_link(n) &&
	       !is_lxlink(n) && !is_special(n);
}

/* The marker totals of @s; caller holds the lock */
static int markers_of(struct refs_stream *s, bool shared,
		      struct refs_markers *m)
{
	u64 off = 0;

	refs_stream_markers_init(s, m, shared);
	return refs_stream_markers_step(s, m, &off, 0);
}

/*
 * system.refs_compressed and system.refs_shared (spec 090 FR-007): bytes of
 * the data in compressed containers or in clusters other files name too,
 * in decimal; read by name, not listed (as the attribute xattrs). Caller
 * holds the lock.
 */
static int marker_xattr(struct node *n, bool shared, u8 **val, size_t *len)
{
	struct refs_markers m;
	struct refs_stream *s;
	int ret;

	if (n->kind != NK_REAL || !has_markers(n))
		return -ENODATA;
	ret = refs_stream_open(fs.ns, &n->e, REFS_S_DATA, NULL, 0, &s);
	if (ret)
		return ret;
	ret = markers_of(s, shared, &m);
	refs_stream_close(s);
	if (ret)
		return ret;
	if (shared && !m.shared_known)
		return -ENODATA;
	*val = malloc(24);
	if (!*val)
		return -ENOMEM;
	*len = snprintf((char *)*val, 24, "%llu",
			(unsigned long long)(shared ? m.shared : m.compressed));
	return 0;
}

static void op_getxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
			size_t size)
{
	static struct sfind f;
	u8 *val = NULL, small[4];
	const u8 *v = small;
	struct node *n;
	size_t len = 0;
	int ret = 0, a;

	a = refs_map_attrib_of(name);
	/*
	 * security.*, trusted.*: none (asked at every write, never commit);
	 * the markers (spec 090) and the descriptor (spec 096) are system.*
	 */
	if (a < 0 && strncmp(name, REFS_EA_XATTR_SYSTEM,
			     sizeof(REFS_EA_XATTR_SYSTEM) - 1) &&
	    strcmp(name, REFS_MAP_REPARSE_XATTR) &&
	    strcmp(name, "system.ntfs_security") &&
	    strcmp(name, "system.refs_compressed") &&
	    strcmp(name, "system.refs_shared") &&
	    strcmp(name, "system.refs_integrity") &&
	    strncmp(name, REFS_MAP_XATTR_PREFIX,
		    sizeof(REFS_MAP_XATTR_PREFIX) - 1)) {
		fuse_reply_err(req, ENODATA);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	wr_sync(n);
	if (!n) {
		ret = -ENOENT;
	} else if (n->kind != NK_REAL) {
		ret = -ENODATA;
	} else if (a >= 0) {
		len = refs_map_attrib(n->e.rec.attributes, a, small);
	} else if (!strcmp(name, "system.refs_integrity")) {
		/* 2.4, F-WR-075: attribute 0x8000 as "1" or "0" */
		small[0] = n->e.rec.attributes & FWR_ATTR_INTEGRITY ? '1' : '0';
		len = 1;
	} else if (!strncmp(name, REFS_EA_XATTR_SYSTEM,
			    sizeof(REFS_EA_XATTR_SYSTEM) - 1)) {
		/* an EA (spec 015 T003), case-insensitive (F-FEAT-056) */
		const char *ean = name + sizeof(REFS_EA_XATTR_SYSTEM) - 1;
		const struct refs_ea *ea;
		struct refs_ea_set set;

		ret = refs_ea_read(fs.ns, &n->e, &set);
		if (!ret) {
			ea = refs_ea_get(&set, (const u8 *)ean, strlen(ean));
			ret = ea ? 0 : -ENODATA;
			if (ea) {
				val = malloc(ea->val_len ? ea->val_len : 1);
				ret = val ? 0 : -ENOMEM;
				if (val) {
					memcpy(val, ea->val, ea->val_len);
					len = ea->val_len;
				}
			}
			refs_ea_free(&set);
		}
		v = val;
	} else if (!strcmp(name, REFS_MAP_REPARSE_XATTR)) {
		struct refs_reparse rp;

		ret = has_raw_reparse(n) ? refs_reparse_read(fs.ns, &n->e, &rp) :
		      -ENODATA;
		if (!ret) {
			val = malloc(rp.buf_len ? rp.buf_len : 1);
			if (val) {
				memcpy(val, rp.buf, rp.buf_len);
				len = rp.buf_len;
			}
			ret = val ? 0 : -ENOMEM;
			refs_reparse_free(&rp);
		}
		v = val;
	} else if (!strncmp(name, REFS_MAP_XATTR_PREFIX,
			    sizeof(REFS_MAP_XATTR_PREFIX) - 1) &&
		   fs.mode != REFS_MAP_NONE) {
		ret = find_stream(&n->e, name + sizeof(REFS_MAP_XATTR_PREFIX) - 1,
				  false, &f);
		if (ret == -ENOENT || (!ret && f.size > REFS_MAP_XATTR_MAX))
			ret = -ENODATA;	/* larger streams: only in the folder */
		if (!ret)
			ret = read_small(&n->e, &f, &val);
		len = f.size;
		v = val;
	} else if (!strcmp(name, "system.ntfs_security")) {
		/* spec 096: the Windows security descriptor (F-WR-044) */
		u32 sdlen = 0;

		val = malloc(REFS_SD_MAX);
		ret = val ? refs_security_get(fs.vol, n->e.rec.sec_hash,
					      n->e.rec.sec_index, val,
					      REFS_SD_MAX, &sdlen) : -ENOMEM;
		if (ret == -EOPNOTSUPP || n->e.rec_err)
			ret = -ENODATA;
		len = sdlen;
		v = val;
	} else if (!strcmp(name, "system.refs_compressed") ||
		   !strcmp(name, "system.refs_shared")) {
		ret = marker_xattr(n, name[12] == 's', &val, &len);
		v = val;
	} else {
		ret = -ENODATA;
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, ret == -ENODATA ? ENODATA : fuse_err(ret));
	else if (!size)
		fuse_reply_xattr(req, len);
	else if (size < len)
		fuse_reply_err(req, ERANGE);
	else
		fuse_reply_buf(req, (const char *)v, len);
	free(val);
}

struct xlist {
	char *buf;
	size_t len, max;
};

static int xlist_add(struct xlist *x, const char *name)
{
	size_t n = strlen(name) + 1;

	if (x->len + n > x->max) {
		size_t m = x->max ? 2 * x->max + n : 256 + n;
		char *p = realloc(x->buf, m);

		if (!p)
			return -ENOMEM;
		x->buf = p;
		x->max = m;
	}
	memcpy(x->buf + x->len, name, n);
	x->len += n;
	return 0;
}

static int xlist_stream(void *ctx, const struct refs_map_stream *ms)
{
	char xn[REFS_MAP_NAME_MAX + 1];

	if (ms->se->size > REFS_MAP_XATTR_MAX ||
	    refs_map_xattr_name(ms->name, ms->len, xn, sizeof(xn)) < 0)
		return 0;	/* only in the stream folder */
	return xlist_add(ctx, xn);
}

/* system.refs_ea.<NAME> for every EA; damaged EAs leave the others listed */
static int xlist_eas(const struct node *n, struct xlist *x)
{
	char xn[REFS_EA_XATTR_NAME_MAX + 1];
	struct refs_ea_set set;
	int ret = 0;
	u32 i;

	if (refs_ea_read(fs.ns, &n->e, &set))
		return 0;	/* logged; the EAs alone are refused */
	for (i = 0; !ret && i < set.n; i++)
		if (refs_ea_xattr_name(&set.e[i], REFS_EA_XATTR_SYSTEM, xn,
				       sizeof(xn)) > 0)
			ret = xlist_add(x, xn);
	refs_ea_free(&set);
	return ret;
}

/* user.<stream> for streams up to 64 KiB, system.refs_reparse, the EAs as
 * system.refs_ea.<NAME>; like ntfs3, the attribute xattrs are not listed
 * (clarification 6)
 */
static void op_listxattr(fuse_req_t req, fuse_ino_t ino, size_t size)
{
	struct xlist x = {};
	struct node *n;
	int ret = 0;

	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	wr_sync(n);
	if (!n)
		ret = -ENOENT;
	else if (n->kind == NK_REAL && fs.mode != REFS_MAP_NONE)
		ret = refs_map_streams(fs.ns, &n->e, xlist_stream, &x);
	if (!ret && n && has_raw_reparse(n))
		ret = xlist_add(&x, REFS_MAP_REPARSE_XATTR);
	if (!ret && n && n->kind == NK_REAL)
		ret = xlist_eas(n, &x);
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, fuse_err(ret));
	else if (!size)
		fuse_reply_xattr(req, x.len);
	else if (size < x.len)
		fuse_reply_err(req, ERANGE);
	else
		fuse_reply_buf(req, x.buf, x.len);
	free(x.buf);
}

/*
 * lsattr (spec 090 FR-008): FS_IOC_GETFLAGS gives c on a file with data in
 * a compressed container, 0 elsewhere; the kernel opens the file for it
 * (a fileh for files and streams). FS_IOC_GETFSLABEL (spec 095): the
 * volume label. Every other ioctl: ENOTTY.
 */
static void op_ioctl(fuse_req_t req, fuse_ino_t ino, unsigned int cmd,
		     void *arg, struct fuse_file_info *fi, unsigned int flags,
		     const void *in_buf, size_t in_bufsz, size_t out_bufsz)
{
	unsigned int fl = 0;
	struct refs_markers m;
	struct fileh *h;
	struct node *n;
	int ret = 0;

	(void)arg;
	(void)flags;
	(void)in_buf;
	(void)in_bufsz;
	if (cmd == (unsigned int)FS_IOC_GETFSLABEL) {	/* spec 095 */
		char label[FSLABEL_MAX];	/* the loop is multi-threaded */
		u8 l16[2 * REFS_LABEL_MAX_UNITS];
		u32 units = 0;

		if (out_bufsz < sizeof(label)) {
			fuse_reply_err(req, EINVAL);
			return;
		}
		pthread_mutex_lock(&fs.lock);
		memset(label, 0, sizeof(label));
		if (!refs_volume_label(fs.vol, l16, &units))
			refs_utf16_to_display(l16, units, label,
					      sizeof(label));
		pthread_mutex_unlock(&fs.lock);
		fuse_reply_ioctl(req, 0, label, sizeof(label));
		return;
	}
	if (cmd != (unsigned int)FS_IOC_GETFLAGS) {
		fuse_reply_err(req, ENOTTY);
		return;
	}
	if (out_bufsz < sizeof(fl)) {
		fuse_reply_err(req, EINVAL);
		return;
	}
	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	if (!n) {
		ret = -ENOENT;
	} else if (has_markers(n) && fi && fi->fh) {
		h = (struct fileh *)(uintptr_t)fi->fh;
		/* rw: no stream until the first read, none after a commit */
		if (fs.rw) {
			wr_sync(h->n);
			if (!h->s)
				ret = fh_stream(h);
		}
		if (!ret)
			ret = markers_of(h->s, false, &m);
		if (!ret && m.compressed)
			fl = FS_COMPR_FL;
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		fuse_reply_err(req, fuse_err(ret));
	else
		fuse_reply_ioctl(req, 0, &fl, sizeof(fl));
}

static const struct fuse_lowlevel_ops ops = {
	.init = op_init,
	.lookup = op_lookup,
	.forget = op_forget,
	.forget_multi = op_forget_multi,
	.getattr = op_getattr,
	.opendir = op_opendir,
	.readdir = op_readdir,
	.readdirplus = op_readdirplus,
	.releasedir = op_releasedir,
	.readlink = op_readlink,
	.open = op_open,
	.read = op_read,
	.lseek = op_lseek,
	.release = op_release,
	.statfs = op_statfs,
	.setattr = op_setattr,
	.mknod = op_mknod,
	.mkdir = op_mkdir,
	.unlink = op_unlink,
	.rmdir = op_rmdir,
	.symlink = op_symlink,
	.rename = op_rename,
	.link = op_link,
	.write = op_write,
	.create = op_create,
	.setxattr = op_setxattr,
	.removexattr = op_removexattr,
	.fallocate = op_fallocate,
	.fsync = op_fsync,
	.fsyncdir = op_fsync,
	.getxattr = op_getxattr,
	.ioctl = op_ioctl,
	.listxattr = op_listxattr,
#if FUSE_MAJOR_VERSION == 3 && FUSE_MINOR_VERSION >= 18
	.statx = op_statx,
#endif
};

/* ---------- options and main ---------- */

enum { KEY_RW, KEY_RO, KEY_HELP, KEY_VERSION, KEY_ALLOW, KEY_COPY };

#define OPT(t, f) { t, offsetof(struct options, f), 1 }

static const struct fuse_opt opt_spec[] = {
	OPT("uid=%u", uid),
	OPT("gid=%u", gid),
	OPT("umask=%o", umask),
	OPT("fmask=%o", fmask),
	OPT("fmask=", have_fmask),
	OPT("dmask=%o", dmask),
	OPT("dmask=", have_dmask),
	OPT("force_version", force_version),
	OPT("nocsum", nocsum),
	OPT("wsl", wsl),
	OPT("cache_mb=%u", cache_mb),
	OPT("cache_mb=", have_cache_mb),
	OPT("streams=%s", streams),
	OPT("streamdir=%s", streamdir),
	OPT("driveletter=%s", driveletter),
	OPT("offset=%s", offset),
	OPT("partition=%u", partition),
	OPT("parent=%s", parent),
	OPT("raw", raw),
	OPT("checkpoint=%s", checkpoint),
	OPT("replay", replay),
	OPT("unverified=%s", unverified),
	OPT("experimental_write", experimental_write),
	OPT("commit=%u", commit_s),
	OPT("commit=", have_commit),
#ifdef REFS_HAVE_EFS
	OPT("pfx=%s", pfx),
	OPT("pfx_pass_file=%s", pfx_pass_file),
#endif
	FUSE_OPT_KEY("allow_other", KEY_ALLOW),
	FUSE_OPT_KEY("allow_root", KEY_ALLOW),
	FUSE_OPT_KEY("rw", KEY_RW),
	FUSE_OPT_KEY("copy=", KEY_COPY),
	FUSE_OPT_KEY("ro", KEY_RO),
	FUSE_OPT_KEY("--help", KEY_HELP),
	FUSE_OPT_KEY("-h", KEY_HELP),
	FUSE_OPT_KEY("--version", KEY_VERSION),
	FUSE_OPT_KEY("-V", KEY_VERSION),
	FUSE_OPT_END
};

static const char usage[] =
	"usage: refs-fuse [-f] [-d] [-s] [-o OPTIONS] IMAGE MOUNTPOINT\n";

static const char help[] =
	"\nMount a ReFS volume, read-only unless -o rw asks for writing. IMAGE is\n"
	"a partition, a disk or a disk image: raw, VHDX, VHD (fixed, dynamic,\n"
	"differencing) or qcow2, with a GPT or MBR; the one ReFS partition is\n"
	"found by itself. Without -o rw nothing is ever written to IMAGE.\n"
	"Through mount(8) or fstab (mount -t fuse.refs-fuse) every mount gets\n"
	"rw unless ro is written: write ro to stay read-only.\n\n"
	"  -o uid=N,gid=N       owner of every file (default: you)\n"
	"  -o umask=M           permission mask (default 022)\n"
	"  -o fmask=M,dmask=M   masks for files and directories\n"
	"  -o driveletter=X     absolute link targets on drive X: point into the\n"
	"                       mount\n"
	"  -o partition=N       use partition N of a disk image\n"
	"  -o offset=BYTES      the volume starts at this byte offset\n"
	"  -o parent=FILE       the parent or backing file of a differencing\n"
	"                       image, instead of its stored path\n"
	"  -o raw               read IMAGE as it is (no VHDX, VHD, qcow2)\n"
	"  -o checkpoint=older  the volume as of its older checkpoint (3.1 to\n"
	"                       3.4, 3.7, 3.14; default newest)\n"
	"  -o replay            a volume that was not shut down cleanly as\n"
	"                       Windows shows it after its log replay, built\n"
	"                       in memory (read-only; the image is not written)\n"
	"  -o unverified=replay allow the replay rules the format facts do not\n"
	"                       verify yet (not tested on real volumes)\n"
	"  -o force_version     accept a 3.x version outside 3.1 to 3.14\n"
	"  -o streams=MODE      named streams: folder (default: the folder\n"
	"                       .refs-streams and user.* xattrs), xattr, none\n"
	"  -o streamdir=NAME    the stream folder's name\n"
	"  -o nocsum            do not verify data checksums (recovery; logged)\n"
	"  -o copy=VIEW         a read-only view of one copy of a Storage Spaces\n"
	"                       mirror, given 2 or 3 times in copy order: a page or\n"
	"                       integrity range that fails is read from the copy\n"
	"                       that verifies; nothing is repaired (spec 056)\n"
	"  -o wsl               owner, group and permissions from WSL's metadata\n"
	"  -o rw                write (beta): raw images and devices of ReFS 3.4,\n"
	"                       3.7 and 3.14 that were shut down cleanly; other\n"
	"                       volumes are refused with the reason (use -o ro\n"
	"                       to read them). Unmount with fusermount3 -u for a\n"
	"                       clean volume; there is no remount\n"
	"  -o ro                read-only (the default; rw and ro conflict)\n"
	"  -o experimental_write  the 2.1 opt-in: an alias of rw since 2.2\n"
	"  -o commit=N          with rw: commit changes every N seconds (1 to\n"
	"                       60, default 5); fsync commits at once\n"
	"  -o cache_mb=N        cache of verified metadata pages, in MiB\n"
	"                       (default 64; 0 turns it off)\n"
#ifdef REFS_HAVE_EFS
	"  -o pfx=FILE          decrypt EFS-encrypted files with the key in FILE\n"
	"                       (PKCS#12; the password is asked on the terminal);\n"
	"                       the mount stays private (no allow_other)\n"
	"  -o pfx_pass_file=F   read the PFX password from the first line of F\n"
#endif

	"  -f                   stay in the foreground\n"
	"  -d                   FUSE debug output (implies -f)\n"
	"  -s                   single-threaded\n\n"
	"Unmount with fusermount3 -u MOUNTPOINT.\n";

static char *image;

static int opt_proc(void *data, const char *arg, int key,
		    struct fuse_args *outargs)
{
	(void)data;
	(void)outargs;
	switch (key) {
	case KEY_RW:
		/* decided before the volume is opened (write_optin()) */
		fs.o.rw = 1;
		return 0;
	case KEY_RO:
		fs.o.ro = 1;
		return 1;	/* passed on to libfuse */
	case KEY_ALLOW:
		fs.o.allow_other = 1;
		return 1;	/* passed on to libfuse */
	case KEY_COPY:
		/* in copy order; more than the room is refused at open */
		if (fs.o.ncopy < REFS_COPIES_MAX + 1)
			fs.o.copy[fs.o.ncopy] = strdup(arg + strlen("copy="));
		fs.o.ncopy++;
		return 0;
	case KEY_HELP:
		printf("%s%s", usage, help);
		exit(REFS_EXIT_OK);
	case KEY_VERSION:
		printf("refs-fuse (linux-refs) %s, libfuse %d.%d\n", REFS_VERSION,
		       FUSE_MAJOR_VERSION, FUSE_MINOR_VERSION);
		exit(REFS_EXIT_OK);
	case FUSE_OPT_KEY_NONOPT:
		if (!image) {
			image = strdup(arg);
			return 0;	/* consumed; the next one is the mount point */
		}
		return 1;
	}
	return 1;
}

/*
 * The request for writing (spec 042 FR-008, FR-010; spec 037 FR-001,
 * FR-002), before the volume is opened: -o rw or the alias
 * experimental_write (one notice) asks for writing, ro wins over the
 * alias, rw and ro together are refused; writing refuses nocsum,
 * force_version and checkpoint=older. Anything else is read-only.
 */
static int write_optin(void)
{
	if (fs.o.experimental_write)
		fprintf(stderr,
			"refs-fuse: %s is no longer needed: it is an alias of rw since 2.2%s\n",
			REFS_WGATE_OPTION, fs.o.ro ? "; ignored with ro" : "");
	if (fs.o.rw && fs.o.ro) {
		fprintf(stderr, "refs-fuse: rw and ro conflict: give one of them\n");
		return -EINVAL;
	}
	if (!refs_wgate_asked(fs.o.ro, fs.o.rw, fs.o.experimental_write))
		return 0;
	if (fs.o.nocsum || fs.o.force_version ||
	    (fs.o.checkpoint && strcmp(fs.o.checkpoint, "newest"))) {
		fprintf(stderr,
			"refs-fuse: %s: read-write refused: not supported yet: rw with %s; use -o ro to read\n",
			image, fs.o.nocsum ? "nocsum" : fs.o.force_version ?
			"force_version" : "checkpoint=older");
		return -EINVAL;
	}
	if (fs.o.have_commit && (fs.o.commit_s < REFS_WSESS_COMMIT_MIN ||
				 fs.o.commit_s > REFS_WSESS_COMMIT_MAX)) {
		fprintf(stderr, "refs-fuse: commit=%u: 1 to 60 seconds\n",
			fs.o.commit_s);
		return -EINVAL;
	}
	if (!fs.o.have_commit)
		fs.o.commit_s = REFS_WSESS_COMMIT_DEFAULT;
	fs.rw = true;
	return 0;
}

#ifdef REFS_TEST_HOOKS
#include "refs_wdev.h"
/*
 * Test build only (spec 037 T005, T006): REFS_FUSE_BOUND=BYTES lowers the
 * data bound of a commit; REFS_FUSE_FAIL_AFTER=N makes the first device
 * write or flush after the Nth commit fail (030's recording device)
 */
static struct refs_wdev *test_wd;
static unsigned long test_after;
static bool test_armed;

static void test_hooks_start(void)
{
	const char *f = getenv("REFS_FUSE_FAIL_AFTER");

	if (!f || refs_wdev_create(fs.dev, &test_wd))
		return;
	refs_ns_close(fs.ns);
	refs_volume_close(fs.vol);
	fs.ns = NULL;
	fs.vol = NULL;
	if (refs_volume_open(&test_wd->dev, NULL, &fs.vol) ||
	    refs_ns_open(fs.vol, &fs.ns))
		exit(REFS_EXIT_START);
	test_after = strtoul(f, NULL, 10);
	test_armed = true;
	if (!test_after) {
		refs_wdev_fail_at(test_wd, 0);
		test_armed = false;
	}
}

static void test_hooks_commit(void)
{
	if (test_armed && fs.w.commits >= test_after) {
		refs_wdev_fail_at(test_wd, test_wd->count);
		test_armed = false;
	}
}

static struct fuse_session *test_se;

/* Nodes the kernel still counts, the root apart */
static u32 test_counted(void)
{
	struct node *n;
	u32 i, c = 0;

	for (i = 0; i < HASH_SIZE; i++)
		for (n = fs.by_ino[i]; n; n = n->next_ino)
			c += n->ino != FUSE_ROOT_ID && n->nlookup;
	return c;
}

/*
 * SIGUSR2 (test build): the kernel forgets what it can, as under memory
 * pressure. Every name of the root is invalidated, so every unused
 * dentry below it goes and its inode is evicted (FORGET); then one line
 * on stderr, after the FORGETs came or 1 second: "refs-fuse: test:
 * evicted, N nodes still counted". A read-write mount commits first, so
 * the root's listing has every name. REFS_FUSE_EVICT_EVERY=N raises it
 * after every N names looked up or listed (signals that come while it
 * runs count once):
 * evictions in the middle of a tree walk (fuse-e2e.sh --evict).
 */
static void *test_evict(void *arg)
{
	sigset_t *set = arg;
	struct dirlist l = {};
	struct node *root;
	size_t i;
	u32 left = 0;
	int sig, t;

	while (!sigwait(set, &sig)) {
		pthread_mutex_lock(&fs.lock);
		if (fs.rw)
			wr_commit();
		root = node_by_ino(FUSE_ROOT_ID);
		if (refs_ns_list(fs.ns, root->e.dir_id, REFS_NS_INFO, collect,
				 &l))
			fprintf(stderr, "refs-fuse: test: the root's listing failed\n");
		pthread_mutex_unlock(&fs.lock);
		for (i = 0; i < l.n; i++)
			fuse_lowlevel_notify_inval_entry(test_se, FUSE_ROOT_ID,
							 l.d[i].name,
							 strlen(l.d[i].name));
		if (fs.sdir_shown)
			fuse_lowlevel_notify_inval_entry(test_se, FUSE_ROOT_ID,
							 fs.sdir,
							 strlen(fs.sdir));
		dirlist_free(&l);
		for (t = 0; t < 100; t++) {
			pthread_mutex_lock(&fs.lock);
			left = test_counted();
			pthread_mutex_unlock(&fs.lock);
			if (!left)
				break;
			usleep(10000);
		}
		fprintf(stderr, "refs-fuse: test: evicted, %u nodes still counted\n",
			left);
		fflush(stderr);
	}
	return NULL;
}

static sigset_t test_set;
static unsigned long test_every, test_lookups;

/* @k more names handed to the kernel (lookups, listing entries) */
static void test_hooks_lookup(unsigned long k)
{
	unsigned long c;

	if (!test_every || !k)
		return;
	c = __atomic_add_fetch(&test_lookups, k, __ATOMIC_RELAXED);
	if (c / test_every != (c - k) / test_every)
		kill(getpid(), SIGUSR2);
}

/*
 * Before the mount and any other thread: SIGUSR2 waits (blocked) for
 * test_evict(), started by test_hooks_run() after fuse_daemonize()
 */
static void test_hooks_session(struct fuse_session *se)
{
	const char *e = getenv("REFS_FUSE_EVICT_EVERY");

	test_se = se;
	test_every = e ? strtoul(e, NULL, 10) : 0;
	sigemptyset(&test_set);
	sigaddset(&test_set, SIGUSR2);
	pthread_sigmask(SIG_BLOCK, &test_set, NULL);
}

static void test_hooks_run(void)
{
	pthread_t t;

	if (!pthread_create(&t, NULL, test_evict, &test_set))
		pthread_detach(t);
}
#else
static void test_hooks_start(void)
{
}

static void test_hooks_commit(void)
{
}

static void test_hooks_session(struct fuse_session *se)
{
	(void)se;
}

static void test_hooks_run(void)
{
}

static void test_hooks_lookup(unsigned long k)
{
	(void)k;
}
#endif

/* The volume open for writing: the mount gates, then the writer (FR-002) */
static int write_start(void)
{
	struct refs_open_opts oo = { 0 };
	char msg[REFS_WGATE_MSG_LEN];
	u64 clock = 0;
	int ret;

	if (!fs.rw)
		return 0;
#ifdef REFS_TEST_HOOKS
	/* the versions whose release waits, as refs-wstep's */
	if (getenv("REFS_TEST_WRITE_OLD"))
		refs_wver_test_old = true;
#endif
	oo.copies = fs.copies.n ? &fs.copies : NULL;	/* spec 056 */
	/*
	 * spec 042 FR-006, spec 041 FR-002: the refusals a replay cannot
	 * change first; then a volume not shut down cleanly is replayed
	 * (a refusal with 041's reason); then the gates on the
	 * replayed state (refs_wgate_unclean() accepts the discard checkpoint
	 * the replay wrote, 041 FR-003). The kernel's refs_write_start() does
	 * the same.
	 */
	ret = refs_wgate_early(fs.vol, REFS_WGATE_RW, msg, sizeof(msg));
	if (!ret && refs_replay_needed(fs.vol)) {
		struct refs_replay r;

		ret = refs_replay_prepare(fs.dev, &oo, REFS_REPLAY_WRITE,
					  fs.o.unverified ?
					  REFS_REPLAY_UNVERIFIED : 0, &r);
		if (ret) {
			fprintf(stderr,
				"refs-fuse: %s: read-write refused: volume not shut down cleanly; log replay refused: %s; use -o ro to read\n",
				image, ret == -EROFS ? r.msg :
				refs_tool_errtext(ret));
			return -EROFS;
		}
		fs.dev->writable = true;
		ret = refs_replay_journal(fs.dev, &oo, &r, fwr_now());
		if (ret) {
			fprintf(stderr,
				"refs-fuse: %s: read-write refused: the change journal could not be recreated after the log replay: %s (%d); use -o ro to read\n",
				image, refs_tool_errtext(ret), ret);
			return -EROFS;
		}
		/*
		 * the replay wrote the volume: open it again from the device,
		 * so that the gates and the writer see the discard checkpoint
		 * (041 FR-002, FR-003)
		 */
		refs_ns_close(fs.ns);
		refs_volume_close(fs.vol);
		fs.ns = NULL;
		fs.vol = NULL;
		ret = refs_volume_open(fs.dev, &oo, &fs.vol);
		if (!ret)
			ret = refs_ns_open(fs.vol, &fs.ns);
		if (ret) {
			fprintf(stderr,
				"refs-fuse: %s: read-write refused: the replayed volume cannot be opened: %s (%d); use -o ro to read\n",
				image, refs_tool_errtext(ret), ret);
			return -EROFS;
		}
		refs_replay_log(&r);
		clock = r.clock;
	}
	if (!ret)
		ret = refs_wgate_mount_replayed(fs.vol, REFS_WGATE_RW, clock, msg,
						sizeof(msg));
	fs.w.replay_clock = clock;
	if (ret) {
		fprintf(stderr, "refs-fuse: %s: read-write refused: %s; use -o ro to read\n",
			image, msg[0] ? msg : "the write gates failed");
		return -EROFS;
	}
	test_hooks_start();
	ret = refs_wsess_start(&fs.w, fs.vol->pc.dev, &oo, fs.vol, fs.ns,
			       fs.o.commit_s);
#ifdef REFS_TEST_HOOKS
	if (!ret && getenv("REFS_FUSE_BOUND"))
		fs.w.data_bound = strtoull(getenv("REFS_FUSE_BOUND"), NULL, 0);
#endif
	if (ret) {
		fprintf(stderr,
			"refs-fuse: %s: read-write refused: not supported yet: %s (%d); use -o ro to read\n",
			image, ret == -EUCLEAN ?
			"a volume that was not shut down cleanly" :
			ret == -EOPNOTSUPP ? "writing this volume" :
			"the writer could not start", ret);
		return ret;
	}
	return 0;
}

static void to_syslog(enum refs_log_level level, const char *line)
{
	static const int prio[] = {
		[REFS_LOG_ERR] = LOG_ERR, [REFS_LOG_WARN] = LOG_WARNING,
		[REFS_LOG_INFO] = LOG_INFO, [REFS_LOG_DBG] = LOG_DEBUG,
	};

	syslog(prio[level], "%s", line);
}

/* fsname=IMAGE with commas and backslashes escaped for libfuse */
static int add_mount_opts(struct fuse_args *args)
{
	size_t len = strlen(image), i, k = 0;
	char *esc = malloc(2 * len + 1), *opt;
	int ret;

	if (!esc)
		return -1;
	for (i = 0; i < len; i++) {
		if (image[i] == ',' || image[i] == '\\')
			esc[k++] = '\\';
		esc[k++] = image[i];
	}
	esc[k] = 0;
	if (asprintf(&opt, "-o%snodev,default_permissions,subtype=refs-fuse,fsname=%s",
		     fs.rw ? "" : "ro,", esc) < 0) {
		free(esc);
		return -1;
	}
	ret = fuse_opt_add_arg(args, opt);
	free(opt);
	free(esc);
	return ret;
}

/* the unmount line of FR-029 and the views released */
static void close_copies(void)
{
	refs_tool_copies_close(&fs.copies);
}

/* copy= (spec 056 FR-026, FR-027): refs_tool_copies_open() */
static int open_copies(void)
{
	if (!fs.o.ncopy)
		return 0;
	pthread_mutex_init(&fs.copies_lock, NULL);
	return refs_tool_copies_open("refs-fuse", image, fs.dev, !!fs.o.parent,
				     (const char *const *)fs.o.copy, fs.o.ncopy,
				     &fs.copies_lock, &fs.copies);
}

/* The volume: image, partition, namespace; the root node */
static int open_volume(void)
{
	struct refs_tool tool = { .name = "refs-fuse" };
	struct refs_open_opts oo = { .force_version = fs.o.force_version,
				     .nocsum = fs.o.nocsum };
	static u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry root;

	struct node *n;
	char *end;
	int ret;
	/* the verified-page cache (spec 012 T006): 64 MiB unless given */
	if (fs.o.have_cache_mb) {
		if (fs.o.cache_mb > 65536) {
			fprintf(stderr, "refs-fuse: cache_mb: at most 65536\n");
			return -EINVAL;
		}
		refs_user_set_pcache((u64)fs.o.cache_mb << 20);
	}

	if (fs.o.offset) {
		tool.offset = strtoull(fs.o.offset, &end, 0);
		if (*end || !*fs.o.offset || *fs.o.offset == '-') {
			fprintf(stderr, "refs-fuse: bad offset=%s\n", fs.o.offset);
			return -EINVAL;
		}
		tool.have_offset = true;
	}
	tool.partition = fs.o.partition;
	tool.img.raw = fs.o.raw;
	tool.rw = fs.rw;
	if (fs.o.checkpoint) {
		if (strcmp(fs.o.checkpoint, "older") &&
		    strcmp(fs.o.checkpoint, "newest")) {
			fprintf(stderr, "refs-fuse: checkpoint=%s: older or newest\n",
				fs.o.checkpoint);
			return -EINVAL;
		}
		oo.older_ckpt = !strcmp(fs.o.checkpoint, "older");
	}
	if (fs.o.parent) {
		tool.img.parents[0] = fs.o.parent;
		tool.img.nparents = 1;
	}
	/* spec 041: R1 on a read-only mount; a read-write one always replays */
	if (fs.o.unverified) {
		if (strcmp(fs.o.unverified, REFS_REPLAY_UNVERIFIED_NAME)) {
			fprintf(stderr, "refs-fuse: unverified=%s: only replay\n",
				fs.o.unverified);
			return -EINVAL;
		}
		tool.unverified_replay = true;
	}
	if (fs.o.replay && oo.older_ckpt) {
		fprintf(stderr, "refs-fuse: replay is not with checkpoint=older\n");
		return -EINVAL;
	}
	tool.replay = fs.o.replay && !fs.rw;
	ret = refs_tool_open(&tool, image, &fs.dev);
	if (ret)
		return ret;
	ret = open_copies();
	if (ret)
		return ret;
	oo.copies = fs.copies.n ? &fs.copies : NULL;
	ret = refs_volume_open(fs.dev, &oo, &fs.vol);
	/* the key is loaded once here and wiped at unmount (spec 017 T007) */
	if (!ret) {
		fs.efs.pfx = fs.o.pfx;
		fs.efs.pass_file = fs.o.pfx_pass_file;
		if (refs_tool_efs_load(&fs.efs, "refs-fuse", fs.vol))
			return -EINVAL;
	}
	if (!ret)
		ret = refs_ns_open(fs.vol, &fs.ns);
	if (!ret)
		ret = refs_ns_resolve(fs.ns, stored, 0, &root, stored);
	if (ret) {
		fprintf(stderr, "refs-fuse: %s: volume cannot be opened: %s (%d)\n",
			image, refs_tool_errtext(ret), ret);
		return ret;
	}
	fs.cluster_size = fs.vol->vbr.cluster_size;
	fs.next_ino = FUSE_ROOT_ID;
	n = node_get(&root, NULL);
	if (!n || n->ino != FUSE_ROOT_ID)
		return -ENOMEM;
	/* a real top-level entry of that name hides the folder (clar. 1) */
	if (fs.mode == REFS_MAP_FOLDER) {
		static u8 n16[2 * REFS_NS_NAME_MAX];
		struct refs_entry e;
		size_t units;

		fs.sdir_shown = true;
		if (!refs_display_to_utf16(fs.sdir, strlen(fs.sdir), n16,
					   REFS_NS_NAME_MAX, &units) &&
		    refs_ns_lookup(fs.ns, root.dir_id, n16, units, &e,
				   stored) != -ENOENT) {
			fs.sdir_shown = false;
			fprintf(stderr,
				"refs-fuse: the volume has its own \"%s\": %s\n",
				fs.sdir,
				"the stream folder is not shown (streamdir= names another)");
		}
	}
	return 0;
}

/*
 * Unmount (FR-004): the timer stops, open handles' pending deletes run
 * as their releases came (the kernel releases every file before the
 * session ends), the last batch commits and the clean dismount follows
 */
static int write_stop(void)
{
	int ret;

	pthread_mutex_lock(&fs.lock);
	fs.stop = true;
	pthread_cond_broadcast(&fs.wake);
	pthread_mutex_unlock(&fs.lock);
	if (fs.started) {
		pthread_join(fs.committer, NULL);
		fs.started = false;
	}
	pthread_mutex_lock(&fs.lock);
	if (fs.w.closed) {
		pthread_mutex_unlock(&fs.lock);
		return 0;
	}
	if (fs.w.pend.count)
		refs_log(REFS_LOG_WARN,
			 "refs-fuse: %u file(s) unlinked while open were still open at unmount; they stay",
			 fs.w.pend.count);
	{
		struct fileh *h;

		for (h = fs.files; h; h = h->next)
			if (h->s) {
				refs_stream_close(h->s);
				h->s = NULL;
			}
	}
	ret = refs_wsess_close(&fs.w);
	fs.vol = fs.w.vol;
	fs.ns = fs.w.ns;
	if (!ret && fs.w.committed)
		refs_log(REFS_LOG_INFO, "refs-fuse: %s: %u commit(s), clean dismount",
			 image, fs.w.commits);
	pthread_mutex_unlock(&fs.lock);
	return ret;
}

int main(int argc, char **argv)
{
	struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
	struct fuse_cmdline_opts co;
	struct fuse_session *se = NULL;
	struct fuse_loop_config lc = { .clone_fd = 0, .max_idle_threads = 10 };
	int ret = REFS_EXIT_START;

	fs.o.uid = getuid();
	fs.o.gid = getgid();
	fs.o.umask = 022;
	if (fuse_opt_parse(&args, &fs.o, opt_spec, opt_proc) == -1)
		return REFS_EXIT_START;
	if (fuse_parse_cmdline(&args, &co) != 0)
		return REFS_EXIT_START;
	if (co.show_help || co.show_version) {
		printf("%s%s", usage, help);
		return REFS_EXIT_OK;
	}
	if (!image || !co.mountpoint) {
		fprintf(stderr, "%s", usage);
		return REFS_EXIT_START;
	}
	if (!fs.o.have_fmask)
		fs.o.fmask = fs.o.umask;
	if (!fs.o.have_dmask)
		fs.o.dmask = fs.o.umask;
	if (fs.o.driveletter) {
		char d = fs.o.driveletter[0] & ~0x20;

		if (d < 'A' || d > 'Z' || (fs.o.driveletter[1] &&
					   strcmp(fs.o.driveletter + 1, ":"))) {
			fprintf(stderr, "refs-fuse: bad driveletter=%s\n",
				fs.o.driveletter);
			return REFS_EXIT_START;
		}
		fs.drive = d;
	}
	fs.mode = REFS_MAP_FOLDER;
	if (fs.o.streams) {
		if (!strcmp(fs.o.streams, "xattr")) {
			fs.mode = REFS_MAP_XATTR;
		} else if (!strcmp(fs.o.streams, "none")) {
			fs.mode = REFS_MAP_NONE;
		} else if (strcmp(fs.o.streams, "folder")) {
			fprintf(stderr, "refs-fuse: bad streams=%s (folder, xattr or none)\n",
				fs.o.streams);
			return REFS_EXIT_START;
		}
	}
	/* decrypted data stays private to the user (clarification 3) */
	if (fs.o.pfx && fs.o.allow_other) {
		fprintf(stderr, "refs-fuse: %s: %s\n",
			"pfx= cannot be combined with allow_other or allow_root",
			"decrypted files stay private to you");
		return REFS_EXIT_START;
	}
	fs.efs.pass_fd = -1;
	fs.sdir = fs.o.streamdir ? fs.o.streamdir : REFS_MAP_STREAM_DIR;
	if (!refs_map_name_ok(fs.sdir, strlen(fs.sdir)) ||
	    !strcmp(fs.sdir, REFS_MAP_OWN)) {
		fprintf(stderr, "refs-fuse: bad streamdir=%s\n", fs.sdir);
		return REFS_EXIT_START;
	}
	if (write_optin())
		return REFS_EXIT_START;
	if (open_volume() || write_start()) {
		if (fs.w.vol) {
			refs_wsess_free(&fs.w);
		} else {
			refs_ns_close(fs.ns);
			refs_volume_close(fs.vol);
		}
		refs_dev_put(fs.dev);
		close_copies();
		return REFS_EXIT_START;
	}
	if (fs.o.nocsum)
		fprintf(stderr, "refs-fuse: nocsum: data checksums are not verified\n");
	if (add_mount_opts(&args))
		return REFS_EXIT_START;

	se = fuse_session_new(&args, &ops, sizeof(ops), NULL);
	if (!se)
		goto out;
	test_hooks_session(se);
	if (fuse_set_signal_handlers(se))
		goto out_session;
	if (fuse_session_mount(se, co.mountpoint))
		goto out_signals;
	fuse_daemonize(co.foreground);
	if (!co.foreground) {
		openlog("refs-fuse", LOG_PID, LOG_DAEMON);
		refs_user_set_log_fn(to_syslog);
		if (fs.o.nocsum)
			syslog(LOG_WARNING, "%s: mounted with nocsum: %s", image,
			       "data checksums are not verified");
		if (fs.o.experimental_write)
			syslog(LOG_NOTICE, "%s: %s is no longer needed: %s%s", image,
			       REFS_WGATE_OPTION, "it is an alias of rw since 2.2",
			       fs.o.ro ? "; ignored with ro" : "");
	}
	test_hooks_run();
	if (fs.rw) {
		/* spec 042 FR-014, before the commit timer runs */
		refs_log(REFS_LOG_INFO,
			 "refs-fuse: %s: mounted read-write (ReFS %u.%u, commit=%u s)",
			 image, fs.w.vol->vbr.major, fs.w.vol->vbr.minor,
			 fs.o.commit_s);
		if (pthread_create(&fs.committer, NULL, committer, NULL))
			goto out_unmount;
		fs.started = true;
	}
	if (co.singlethread)
		ret = fuse_session_loop(se);
	else
		ret = fuse_session_loop_mt(se, &lc);
	ret = ret ? REFS_EXIT_SOME : REFS_EXIT_OK;
out_unmount:
	if (fs.rw && write_stop())
		ret = REFS_EXIT_SOME;
	fuse_session_unmount(se);
out_signals:
	fuse_remove_signal_handlers(se);
out_session:
	fuse_session_destroy(se);
out:
	free(co.mountpoint);
	fuse_opt_free_args(&args);
	if (fs.rw) {
		write_stop();
		refs_wsess_free(&fs.w);
	} else {
		refs_ns_close(fs.ns);
		refs_volume_close(fs.vol);
	}
	refs_dev_put(fs.dev);
	close_copies();
	refs_tool_efs_free(&fs.efs);
	return ret;
}
