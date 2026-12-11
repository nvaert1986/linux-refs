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
 * read-only and the mount is read-only (Principle I).
 */
#define FUSE_USE_VERSION 310

#include <errno.h>
#include <fuse_lowlevel.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <syslog.h>
#include <unistd.h>

#include "refs_le.h"
#include "refs_map.h"
#include "refs_ns.h"
#include "refs_ea.h"
#include "refs_reparse.h"
#include "refs_stream.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_utf.h"
#include "refs_volume.h"
#include "refs_volinfo.h"

#define NAME_BYTES	(3 * 2 * REFS_NS_NAME_MAX + 8)
#define HASH_SIZE	65536
#define TIMEOUT		86400.0		/* the volume never changes */
#define FILETIME_UNIX	116444736000000000ULL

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
	fuse_ino_t ino;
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
	struct node *next_id;	/* hash chains */
	struct node *next_ino;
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
	int rw;
	char *pfx;		/* -o pfx=FILE (spec 017 T007) */
	char *pfx_pass_file;
	int allow_other;	/* allow_other or allow_root was given */
};

static struct {
	pthread_mutex_t lock;	/* around the core and the node table */
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct options o;
	struct refs_tool_efs efs;	/* -o pfx= */
	u16 drive;
	enum refs_map_mode mode;	/* streams= */
	const char *sdir;		/* the stream folder's name */
	bool sdir_shown;		/* folder mode and no real entry of that name */
	struct node *by_id[HASH_SIZE];
	struct node *by_ino[HASH_SIZE];
	fuse_ino_t next_ino;
	u32 cluster_size;
} fs = { .lock = PTHREAD_MUTEX_INITIALIZER };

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

static bool is_link(const struct node *n);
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
	if (kind == NK_REAL && is_link(n)) {	/* st_size: the target */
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

static void node_drop(struct node *n)
{
	struct node **pp;

	if (n->ino == FUSE_ROOT_ID || n->nlookup || n->open)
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
	free(n);
}

/* ---------- attributes ---------- */

static u32 tag_of(const struct refs_entry *e)
{
	return refs_entry_tag(e);
}

static bool entry_is_link(const struct refs_entry *e)
{
	return refs_entry_ftype(e) == REFS_FT_LINK;
}

/* Windows' AF_UNIX sockets are Linux sockets (spec 018, F-REC-088) */
static bool is_sock(const struct node *n)
{
	return n->kind == NK_REAL && refs_entry_ftype(&n->e) == REFS_FT_SOCK;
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
static void node_wsl(struct node *n, struct stat *st)
{
	struct refs_ea_set set;

	if (!n->wsl_read) {
		n->wsl_read = 1;
		if (!refs_ea_read(fs.ns, &n->e, &set)) {
			refs_ea_wsl(&set, &n->wsl);
			refs_ea_free(&set);
		}
	}
	if (n->wsl.have & REFS_WSL_UID)
		st->st_uid = n->wsl.uid;
	if (n->wsl.have & REFS_WSL_GID)
		st->st_gid = n->wsl.gid;
	if (n->wsl.have & REFS_WSL_MODE)
		st->st_mode = (st->st_mode & S_IFMT) | (n->wsl.mode & 0777);
}

/* stat of a node (FR-012); owner and modes from the options (FR-002) */
static void node_stat(struct node *n, struct stat *st)
{
	const struct refs_record *r = &n->e.rec;

	memset(st, 0, sizeof(*st));
	st->st_ino = n->ino;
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
	} else if (is_link(n)) {
		st->st_mode = S_IFLNK | 0777;
		st->st_nlink = 1;
		st->st_size = n->link_len;
	} else if (n->e.is_dir) {
		st->st_mode = S_IFDIR | (0777 & ~fs.o.dmask);
		st->st_nlink = 1;	/* unknown: find takes no shortcuts */
	} else if (is_sock(n)) {
		st->st_mode = S_IFSOCK | (0666 & ~fs.o.fmask);
		st->st_nlink = r->link_count ? r->link_count : 1;
	} else {
		st->st_mode = S_IFREG | (0666 & ~fs.o.fmask);
		st->st_nlink = r->link_count ? r->link_count : 1;
		st->st_size = r->size;
		st->st_blocks = r->alloc_size / 512;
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
	(void)conn;		/* read-only: the defaults fit */
}

static void reply_entry(fuse_req_t req, struct node *n)
{
	struct fuse_entry_param ep = {
		.ino = n->ino,
		.attr_timeout = TIMEOUT,
		.entry_timeout = TIMEOUT,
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
	size_t units;
	int ret;

	pthread_mutex_lock(&fs.lock);
	p = node_by_ino(parent);
	if (!p || !is_dir(p)) {
		ret = p ? ENOTDIR : ENOENT;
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
			n = node_get_kind(NK_SNAPLIST, &p->e, p, NULL, 0, 0);
			goto found;
		}
		ret = find_stream(&p->e, name, snap, &f);
		if (ret) {
			ret = fuse_err(ret);
			goto err;
		}
		n = node_get_kind(snap ? NK_SNAPFILE : NK_SFILE, &p->e, p,
				  f.name16, f.units, f.size);
		goto found;
	}
	if (p->kind == NK_MIRROR && !strcmp(name, REFS_MAP_OWN)) {
		if (!has_streams(&p->e)) {
			ret = ENOENT;
			goto err;
		}
		n = node_get_kind(NK_SLIST, &p->e, p, NULL, 0, 0);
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
	ret = refs_ns_lookup(fs.ns, p->e.dir_id, name16, units, &e, stored);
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
			n = node_get_kind(NK_MIRROR, &e, p, NULL, 0, 0);
		} else if (has_streams(&e)) {
			n = node_get_kind(NK_SLIST, &e, p, NULL, 0, 0);
		} else {
			ret = ENOENT;
			goto err;
		}
	} else {
		n = node_get(&e, p);
	}
found:
	if (!n) {
		ret = ENOMEM;
		goto err;
	}
	reply_entry(req, n);
	pthread_mutex_unlock(&fs.lock);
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
	if (n)
		node_stat(n, &st);
	pthread_mutex_unlock(&fs.lock);
	if (n)
		fuse_reply_attr(req, &st, TIMEOUT);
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
	fuse_reply_statx(req, 0, &sx, TIMEOUT);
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
	fuse_ino_t self, parent;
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
	if (!n || !is_dir(n)) {
		ret = n ? ENOTDIR : ENOENT;
	} else {
		ret = list_node(n, l);
		ret = ret ? fuse_err(ret) : 0;
		if (!ret) {
			l->self = n->ino;
			l->parent = n->parent;
			n->open++;
		}
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret)
		goto err;
	for (i = 0; i < l->n; i++)
		l->d[i].e.name = l->d[i].name16;
	fi->fh = (uintptr_t)l;
	fi->keep_cache = 1;
	fi->cache_readdir = 1;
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
			.attr_timeout = TIMEOUT, .entry_timeout = TIMEOUT,
		};
		const char *name = i == 0 ? "." : i == 1 ? ".." : l->d[i - 2].name;
		struct node *n = NULL;

		if (i < 2) {
			n = node_by_ino(i == 0 ? l->self : l->parent);
			if (n)
				node_stat(n, &ep.attr);
			ep.attr.st_ino = i == 0 ? l->self : l->parent;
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
 * backslashes kept single. Return: its length, or a negative errno.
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
	if (!n)
		ret = -ENOENT;
	else if (!is_link(n))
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
};

static void op_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct fileh *h;
	struct node *n;
	int ret = 0;

	if ((fi->flags & O_ACCMODE) != O_RDONLY ||
	    fi->flags & (O_TRUNC | O_APPEND)) {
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
	if (!n)
		ret = -ENOENT;
	else if (n->kind == NK_SFILE)	/* a named stream (spec 009) */
		ret = refs_stream_open(fs.ns, &n->e, REFS_S_NAMED, n->sname,
				       n->slen, &h->s);
	else if (n->kind == NK_SNAPFILE)	/* a snapshot (spec 014) */
		ret = refs_stream_open(fs.ns, &n->e, REFS_S_SNAPSHOT, n->sname,
				       n->slen, &h->s);
	else if (n->kind != NK_REAL || n->e.is_dir)
		ret = -EISDIR;
	else if (is_sock(n))	/* as Linux answers for a socket */
		ret = -ENXIO;
	else
		ret = refs_stream_open(fs.ns, &n->e, REFS_S_DATA, NULL, 0, &h->s);
	if (!ret) {
		h->n = n;
		n->open++;
	}
	pthread_mutex_unlock(&fs.lock);
	if (ret) {
		free(h);
		fuse_reply_err(req, fuse_err(ret));
		return;
	}
	fi->fh = (uintptr_t)h;
	fi->keep_cache = 1;	/* the volume never changes (FR-022) */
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
	refs_stream_close(h->s);
	if (h->n->open) {
		h->n->open--;
		node_drop(h->n);
	}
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
	sv.f_flag = ST_RDONLY;
	pthread_mutex_unlock(&fs.lock);
	fuse_reply_statfs(req, &sv);
}

/* ---------- read-only (FR-030) and xattrs (spec 009) ---------- */

static void op_setattr(fuse_req_t req, fuse_ino_t ino, struct stat *attr,
		       int to_set, struct fuse_file_info *fi)
{
	(void)ino; (void)attr; (void)to_set; (void)fi;
	fuse_reply_err(req, EROFS);
}

static void op_mknod(fuse_req_t req, fuse_ino_t parent, const char *name,
		     mode_t mode, dev_t rdev)
{
	(void)parent; (void)name; (void)mode; (void)rdev;
	fuse_reply_err(req, EROFS);
}

static void op_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name,
		     mode_t mode)
{
	(void)parent; (void)name; (void)mode;
	fuse_reply_err(req, EROFS);
}

static void op_unlink(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	(void)parent; (void)name;
	fuse_reply_err(req, EROFS);
}

static void op_symlink(fuse_req_t req, const char *link, fuse_ino_t parent,
		       const char *name)
{
	(void)link; (void)parent; (void)name;
	fuse_reply_err(req, EROFS);
}

static void op_rename(fuse_req_t req, fuse_ino_t parent, const char *name,
		      fuse_ino_t newparent, const char *newname,
		      unsigned int flags)
{
	(void)parent; (void)name; (void)newparent; (void)newname; (void)flags;
	fuse_reply_err(req, EROFS);
}

static void op_link(fuse_req_t req, fuse_ino_t ino, fuse_ino_t newparent,
		    const char *newname)
{
	(void)ino; (void)newparent; (void)newname;
	fuse_reply_err(req, EROFS);
}

static void op_write(fuse_req_t req, fuse_ino_t ino, const char *buf,
		     size_t size, off_t off, struct fuse_file_info *fi)
{
	(void)ino; (void)buf; (void)size; (void)off; (void)fi;
	fuse_reply_err(req, EROFS);
}

static void op_create(fuse_req_t req, fuse_ino_t parent, const char *name,
		      mode_t mode, struct fuse_file_info *fi)
{
	(void)parent; (void)name; (void)mode; (void)fi;
	fuse_reply_err(req, EROFS);
}

static void op_setxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
			const char *value, size_t size, int flags)
{
	(void)ino; (void)name; (void)value; (void)size; (void)flags;
	fuse_reply_err(req, EROFS);
}

static void op_removexattr(fuse_req_t req, fuse_ino_t ino, const char *name)
{
	(void)ino; (void)name;
	fuse_reply_err(req, EROFS);
}

static void op_fallocate(fuse_req_t req, fuse_ino_t ino, int mode,
			 off_t offset, off_t length, struct fuse_file_info *fi)
{
	(void)ino; (void)mode; (void)offset; (void)length; (void)fi;
	fuse_reply_err(req, EROFS);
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
	return n->kind == NK_REAL && !n->e.is_dir && !is_link(n) && !is_sock(n);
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
	pthread_mutex_lock(&fs.lock);
	n = node_by_ino(ino);
	if (!n) {
		ret = -ENOENT;
	} else if (n->kind != NK_REAL) {
		ret = -ENODATA;
	} else if (a >= 0) {
		len = refs_map_attrib(n->e.rec.attributes, a, small);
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
	.rmdir = op_unlink,
	.symlink = op_symlink,
	.rename = op_rename,
	.link = op_link,
	.write = op_write,
	.create = op_create,
	.setxattr = op_setxattr,
	.removexattr = op_removexattr,
	.fallocate = op_fallocate,
	.getxattr = op_getxattr,
	.ioctl = op_ioctl,
	.listxattr = op_listxattr,
#if FUSE_MAJOR_VERSION == 3 && FUSE_MINOR_VERSION >= 18
	.statx = op_statx,
#endif
};

/* ---------- options and main ---------- */

enum { KEY_RW, KEY_HELP, KEY_VERSION, KEY_ALLOW };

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
#ifdef REFS_HAVE_EFS
	OPT("pfx=%s", pfx),
	OPT("pfx_pass_file=%s", pfx_pass_file),
#endif
	FUSE_OPT_KEY("allow_other", KEY_ALLOW),
	FUSE_OPT_KEY("allow_root", KEY_ALLOW),
	FUSE_OPT_KEY("rw", KEY_RW),
	FUSE_OPT_KEY("--help", KEY_HELP),
	FUSE_OPT_KEY("-h", KEY_HELP),
	FUSE_OPT_KEY("--version", KEY_VERSION),
	FUSE_OPT_KEY("-V", KEY_VERSION),
	FUSE_OPT_END
};

static const char usage[] =
	"usage: refs-fuse [-f] [-d] [-s] [-o OPTIONS] IMAGE MOUNTPOINT\n";

static const char help[] =
	"\nMount a ReFS volume read-only. IMAGE is a partition, a disk or a disk\n"
	"image: raw, VHDX, VHD (fixed, dynamic, differencing) or qcow2, with a\n"
	"GPT or MBR; the one ReFS partition is found by itself. Images are\n"
	"never written to.\n\n"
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
	"  -o force_version     accept a 3.x version outside 3.1 to 3.14\n"
	"  -o streams=MODE      named streams: folder (default: the folder\n"
	"                       .refs-streams and user.* xattrs), xattr, none\n"
	"  -o streamdir=NAME    the stream folder's name\n"
	"  -o nocsum            do not verify data checksums (recovery; logged)\n"
	"  -o wsl               owner, group and permissions from WSL's metadata\n"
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
		fprintf(stderr, "refs-fuse: the mount is always read-only (rw refused)\n");
		exit(REFS_EXIT_START);
	case KEY_ALLOW:
		fs.o.allow_other = 1;
		return 1;	/* passed on to libfuse */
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
	if (asprintf(&opt, "-oro,nodev,default_permissions,subtype=refs-fuse,fsname=%s",
		     esc) < 0) {
		free(esc);
		return -1;
	}
	ret = fuse_opt_add_arg(args, opt);
	free(opt);
	free(esc);
	return ret;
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
	ret = refs_tool_open(&tool, image, &fs.dev);
	if (ret)
		return ret;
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
	if (open_volume())
		return REFS_EXIT_START;
	if (fs.o.nocsum)
		fprintf(stderr, "refs-fuse: nocsum: data checksums are not verified\n");
	if (add_mount_opts(&args))
		return REFS_EXIT_START;

	se = fuse_session_new(&args, &ops, sizeof(ops), NULL);
	if (!se)
		goto out;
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
	}
	if (co.singlethread)
		ret = fuse_session_loop(se);
	else
		ret = fuse_session_loop_mt(se, &lc);
	ret = ret ? REFS_EXIT_SOME : REFS_EXIT_OK;
	fuse_session_unmount(se);
out_signals:
	fuse_remove_signal_handlers(se);
out_session:
	fuse_session_destroy(se);
out:
	free(co.mountpoint);
	fuse_opt_free_args(&args);
	refs_ns_close(fs.ns);
	refs_volume_close(fs.vol);
	refs_dev_put(fs.dev);
	refs_tool_efs_free(&fs.efs);
	return ret;
}
