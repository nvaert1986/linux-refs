// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wstep.c - the core executor of the writer fuzzer (spec 044 part B,
 * T006, T009, T010, T011); see refs_wstep.h.
 *
 * Choices of this file (test code; the facts are the core's):
 *  - the operations follow refs-fuse's write operations call by call
 *    (userspace/fuse/refs-fuse.c: wr_pre, wr_space, the -EAGAIN commit and
 *    retry, wr_post with its bound commits, the read-only checks, the
 *    unlink of an open file and its delete at the last close); the checks
 *    the VFS makes before a file system sees a call (an existing name,
 *    the kinds of a rename's two ends, RENAME_NOREPLACE) are made here;
 *  - a poisoned session answers every change -EROFS and every commit -EIO
 *    before any lookup (spec 038 FR-006), so a fault run has one rule;
 *  - one thread, no clock: the time of operation i is WS_CLOCK_BASE plus
 *    i + 1 seconds; the overlay is a hash map read by block number, never
 *    iterated, so nothing depends on memory addresses (FR-016);
 *  - the cut points and the loss of a cut are tests/crash/replay.py's
 *    (SplitMix64 on integers), so replay.py makes the same image from the
 *    write log this file emits (event i has the time i, ops.json the event
 *    counts, which opstate.py compares the same way).
 */
#include <fcntl.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "refs_le.h"
#include "refs_map.h"
#include "refs_mlog.h"
#include "refs_name.h"
#include "refs_sha256.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "tests/refs_wstep.h"
#include "refs_wea.h"
#include "refs_reparse.h"
#include "refs_wrp.h"
#include "refs_w1x_rec.h"
#include "refs_wdirrow.h"
#include "refs_wrec.h"

extern char **environ;

/* ---------- the overlay ---------- */

struct ws_ovp {
	struct refs_dev *base;
	u64 *keys;		/* block number + 1; 0: empty */
	u8 **blk;
	u64 cap;		/* a power of two */
	u64 n;
};

static u64 ov_hash(u64 k)
{
	k ^= k >> 33;
	k *= 0xFF51AFD7ED558CCDULL;
	k ^= k >> 33;
	return k;
}

static u8 *ov_find(const struct ws_ovp *o, u64 b)
{
	u64 i;

	if (!o->cap)
		return NULL;
	for (i = ov_hash(b) & (o->cap - 1); o->keys[i];
	     i = (i + 1) & (o->cap - 1))
		if (o->keys[i] == b + 1)
			return o->blk[i];
	return NULL;
}

static int ov_grow(struct ws_ovp *o)
{
	u64 ncap = o->cap ? o->cap * 2 : 1024, i, j;
	u64 *keys = calloc(ncap, sizeof(*keys));
	u8 **blk = calloc(ncap, sizeof(*blk));

	if (!keys || !blk) {
		free(keys);
		free(blk);
		return -ENOMEM;
	}
	for (i = 0; i < o->cap; i++) {
		if (!o->keys[i])
			continue;
		for (j = ov_hash(o->keys[i] - 1) & (ncap - 1); keys[j];
		     j = (j + 1) & (ncap - 1))
			;
		keys[j] = o->keys[i];
		blk[j] = o->blk[i];
	}
	free(o->keys);
	free(o->blk);
	o->keys = keys;
	o->blk = blk;
	o->cap = ncap;
	return 0;
}

/* The block @b, made from the base when it is new */
static int ov_get(struct ws_ovp *o, u64 b, u8 **out)
{
	u64 i, at = b * WS_BLK, size = o->base->size;
	u8 *p = ov_find(o, b);
	int ret;

	if (p) {
		*out = p;
		return 0;
	}
	if ((o->n + 1) * 10 > o->cap * 7) {
		ret = ov_grow(o);
		if (ret)
			return ret;
	}
	p = calloc(1, WS_BLK);
	if (!p)
		return -ENOMEM;
	ret = refs_dev_read(o->base, at, p,
			    size - at < WS_BLK ? size - at : WS_BLK);
	if (ret) {
		free(p);
		return ret;
	}
	for (i = ov_hash(b) & (o->cap - 1); o->keys[i]; i = (i + 1) & (o->cap - 1))
		;
	o->keys[i] = b + 1;
	o->blk[i] = p;
	o->n++;
	*out = p;
	return 0;
}

static int ov_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct ws_ovp *o = dev->priv;
	u64 b, end = off + len;
	int ret = refs_dev_read(o->base, off, buf, len);

	if (ret || !o->n)
		return ret;
	for (b = off / WS_BLK; b * WS_BLK < end; b++) {
		u64 from = b * WS_BLK > off ? b * WS_BLK : off;
		u64 to = (b + 1) * WS_BLK < end ? (b + 1) * WS_BLK : end;
		const u8 *p = ov_find(o, b);

		if (p)
			memcpy((u8 *)buf + (from - off), p + (from - b * WS_BLK),
			       to - from);
	}
	return 0;
}

static int ov_write(struct refs_dev *dev, u64 off, const void *buf,
		    size_t len)
{
	struct ws_ovp *o = dev->priv;
	u64 b, end = off + len;
	int ret;

	for (b = off / WS_BLK; b * WS_BLK < end; b++) {
		u64 from = b * WS_BLK > off ? b * WS_BLK : off;
		u64 to = (b + 1) * WS_BLK < end ? (b + 1) * WS_BLK : end;
		u8 *p;

		ret = ov_get(o, b, &p);
		if (ret)
			return ret;
		memcpy(p + (from - b * WS_BLK), (const u8 *)buf + (from - off),
		       to - from);
	}
	return 0;
}

/* memory: a flush has nothing to do (the recorder above records it) */
static int ov_flush(struct refs_dev *dev)
{
	return 0;
}

static void ov_release(struct refs_dev *dev)
{
	struct ws_ovp *o = dev->priv;
	u64 i;

	for (i = 0; i < o->cap; i++)
		free(o->blk[i]);
	free(o->keys);
	free(o->blk);
	free(o);
	free(dev);
}

static const struct refs_dev_ops ov_ops = {
	.read = ov_read,
	.write = ov_write,
	.flush = ov_flush,
	.release = ov_release,
};

/**
 * ws_ov_create() - a writable overlay in memory over a read-only device
 * @base: the seed; borrowed, never written, outlives the overlay
 * @out: the overlay, released with refs_dev_put()
 *
 * Return: 0 or -ENOMEM.
 */
int ws_ov_create(struct refs_dev *base, struct refs_dev **out)
{
	struct refs_dev *d = calloc(1, sizeof(*d));
	struct ws_ovp *o = calloc(1, sizeof(*o));

	if (!d || !o) {
		free(d);
		free(o);
		return -ENOMEM;
	}
	o->base = base;
	d->ops = &ov_ops;
	d->priv = o;
	d->size = base->size;
	d->writable = true;
	*out = d;
	return 0;
}

/**
 * ws_ov_bytes() - memory the overlay holds
 * @ov: an overlay of ws_ov_create()
 *
 * Return: bytes of its blocks and its table.
 */
u64 ws_ov_bytes(const struct refs_dev *ov)
{
	const struct ws_ovp *o = ov->priv;

	return o->n * WS_BLK + o->cap * (sizeof(u64) + sizeof(u8 *));
}

/**
 * ws_ov_save() - the overlay's image as a sparse file
 * @ov: the overlay
 * @seed: the path of its base image (copied with cp --sparse=always)
 * @path: the new file; must not exist
 *
 * Return: 0, or a negative errno.
 */
int ws_ov_save(struct refs_dev *ov, const char *seed, const char *path)
{
	const struct ws_ovp *o = ov->priv;
	char *const argv[] = { "cp", "--sparse=always", "--reflink=auto", "--",
			       (char *)seed, (char *)path, NULL };
	int fd, st, ret = 0;
	pid_t pid;
	u64 i;

	if (!access(path, F_OK))
		return -EEXIST;
	if (posix_spawnp(&pid, "cp", NULL, NULL, argv, environ))
		return -EIO;
	if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st))
		return -EIO;
	/* cp keeps the mode of a read-only seed */
	if (chmod(path, 0644))
		return -errno;
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	for (i = 0; !ret && i < o->cap; i++) {
		u64 at, n;

		if (!o->keys[i])
			continue;
		at = (o->keys[i] - 1) * WS_BLK;
		n = ov->size - at < WS_BLK ? ov->size - at : WS_BLK;
		if (pwrite(fd, o->blk[i], n, at) != (ssize_t)n)
			ret = -EIO;
	}
	if (close(fd) && !ret)
		ret = -EIO;
	return ret;
}

static int view_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static void view_release(struct refs_dev *dev)
{
	free(dev);
}

static const struct refs_dev_ops view_ops = {
	.read = view_read,
	.release = view_release,
};

/**
 * ws_view_create() - a read-only face of a device (the checks' volume)
 * @dev: the device; borrowed
 * @out: the face, released with refs_dev_put()
 *
 * Return: 0 or -ENOMEM.
 */
int ws_view_create(struct refs_dev *dev, struct refs_dev **out)
{
	struct refs_dev *d = calloc(1, sizeof(*d));

	if (!d)
		return -ENOMEM;
	d->ops = &view_ops;
	d->priv = dev;
	d->size = dev->size;
	*out = d;
	return 0;
}

/* ---------- content ---------- */

/**
 * ws_lab_bytes() - the lab content stream (tests/lab/verify/labcontent.py)
 * @seed: the seed, as a decimal string
 * @key: the path without its leading "/", ":<stream>" for a named stream
 * @off: offset in the stream
 * @out: @len bytes
 * @len: how many
 *
 * Byte o of (seed, key) is byte o % 32 of SHA256("linux-refs-lab-v1\0" seed
 * "\0" key "\0" o / 32), as tests/kernel/init.c makes it.
 */
void ws_lab_bytes(const char *seed, const char *key, u64 off, u8 *out,
		  size_t len)
{
	u64 block = off / 32;
	size_t skip = off % 32, done = 0;

	while (done < len) {
		struct refs_sha256 c;
		u8 dig[32];
		char num[24];
		size_t n;

		refs_sha256_init(&c);
		refs_sha256_update(&c, "linux-refs-lab-v1", 18);
		refs_sha256_update(&c, seed, strlen(seed) + 1);
		refs_sha256_update(&c, key, strlen(key) + 1);
		snprintf(num, sizeof(num), "%llu", (unsigned long long)block);
		refs_sha256_update(&c, num, strlen(num));
		refs_sha256_final(&c, dig);
		n = 32 - skip < len - done ? 32 - skip : len - done;
		memcpy(out + done, dig + skip, n);
		done += n;
		skip = 0;
		block++;
	}
}

/* ---------- the session ---------- */

/* the core's is_open (034): a handle holds file @number of @dir open */
static bool ws_is_open(void *ctx, u64 dir, u64 number)
{
	struct ws *s = ctx;
	u32 i;

	for (i = 0; i < WS_MAXF; i++)
		if (s->files[i].used && s->files[i].open &&
		    s->files[i].fdir == dir && s->files[i].fnum == number)
			return true;
	return false;
}

static void ws_ctx(struct ws *s, struct refs_wns_ctx *c,
		   struct refs_wusn_hctx *uh)
{
	refs_wsess_ctx(&s->w, c);
	c->is_open = ws_is_open;
	c->open_ctx = s;
	c->usn_h = uh && s->w.usn ? uh : NULL;
}

/**
 * ws_commit() - commit the open transaction, as refs-fuse's wr_commit()
 * @s: the executor
 *
 * The commit callback runs after every commit that wrote one.
 *
 * Return: 0, or -EIO (poisoned).
 */
int ws_commit(struct ws *s)
{
	u32 before = s->w.commits;
	int ret;

	if (!s->w.changed)
		return s->w.poisoned ? -EIO : 0;
	ret = refs_wsess_commit(&s->w);
	if (s->w.commits != before && s->on_commit)
		s->on_commit(s, s->ctx);
	return ret;
}

/* -EAGAIN (034): commit and run the operation once more (wr_again) */
static bool ws_again(struct ws *s, int ret)
{
	return refs_wsess_again(&s->w, ret) && !ws_commit(s);
}

/* After a core call: account, poison, commit at a bound (wr_post) */
static int ws_post(struct ws *s, int ret, u64 data)
{
	if (ret == -EAGAIN && !s->w.poisoned)
		ret = -EIO;
	ret = refs_wsess_done(&s->w, ret, data);
	if (!ret && refs_wsess_due(&s->w))
		ws_commit(s);
	return ret;
}

/* FR-015 as refs-fuse's wr_room(): ENOSPC, or EIO when the commit failed */
static int ws_room(struct ws *s, const struct refs_wsess_ask *q)
{
	if (refs_wsess_room(&s->w, q))
		return 0;
	if (!s->w.changed || s->w.poisoned || ws_commit(s))
		return refs_wsess_no_room(&s->w);
	return refs_wsess_room(&s->w, q) ? 0 : refs_wsess_no_room(&s->w);
}

static int ws_space(struct ws *s, u64 bytes)
{
	u64 cs = s->w.vol->vbr.cluster_size;
	const struct refs_wsess_ask q = { .data = (bytes + cs - 1) / cs };

	return ws_room(s, &q);
}

/* wr_space_file() */
static int ws_space_file(struct ws *s, const struct refs_record *r, u64 end,
			 u64 bytes)
{
	u64 cs = s->w.vol->vbr.cluster_size;
	const struct refs_wsess_ask q = {
		.data = (bytes + cs - 1) / cs, .file = true,
		.has = r->size > r->alloc_size ? r->size : r->alloc_size,
		.end = end,
		.sparse = r->attributes & REFS_ATTR_SPARSE };

	return ws_room(s, &q);
}

static int ws_name(const char *name, size_t len, u8 *out, u16 *units)
{
	size_t u = 0;
	int ret = refs_display_to_utf16(name, len, out, REFS_NS_NAME_MAX, &u);

	if (ret)
		return ret == -ENAMETOOLONG ? ret : -EINVAL;
	if (!u)
		return -EINVAL;
	*units = (u16)u;
	return 0;
}

/*
 * The entry of name @n16 of folder @dir as the open transaction has it
 * (refs-fuse's wr_child() and wr_view()); a name a pending delete hides is
 * not there unless @hidden; a hard link's name the view cannot give
 * commits first
 */
static int ws_lookup(struct ws *s, u64 dir, const u8 *n16, u16 units,
		     struct refs_entry *e, u8 *stored, bool hidden)
{
	struct refs_wns_ctx c;
	bool changed = false;
	int ret;

	if (!hidden && refs_wpend_lookup(&s->w.pend, s->w.ns->upcase, false,
					 dir, n16, units))
		return -ENOENT;
	if (s->w.changed && !s->w.poisoned) {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_lookup(s->w.tx, &c, dir, n16, units, e, stored,
				      &changed);
		if (ret != -EAGAIN)
			goto out;
		if (ws_commit(s))
			return -EIO;
	}
	ret = refs_ns_lookup(s->w.ns, dir, n16, units, e, stored);
out:
	if (!ret && e->rec_err)
		ret = e->rec_err;
	return ret;
}

/*
 * a path's parent folder and last name; "/" sets @root. @above has the
 * folders the path lies in, the parent last (the root is left out)
 */
#define WS_DEPTH	32

struct ws_path {
	u64 pdir;
	u64 above[WS_DEPTH];
	u32 nabove;
	u8 n16[2 * REFS_NS_NAME_MAX];
	u16 units;
	bool root;
};

static int ws_parent(struct ws *s, const char *path, struct ws_path *p)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	const char *c = path, *slash;
	struct refs_entry e;
	u64 dir = REFS_NS_ROOT;
	int ret;

	memset(p, 0, sizeof(*p));
	if (!path || *c != '/')
		return -EINVAL;
	while (*c == '/')
		c++;
	if (!*c) {
		p->root = true;
		p->pdir = REFS_NS_ROOT;
		return 0;
	}
	for (;;) {
		size_t len;

		slash = strchr(c, '/');
		len = slash ? (size_t)(slash - c) : strlen(c);
		ret = ws_name(c, len, p->n16, &p->units);
		if (ret)
			return ret;
		if (!slash || !slash[1]) {
			p->pdir = dir;
			return 0;
		}
		ret = ws_lookup(s, dir, p->n16, p->units, &e, stored, false);
		if (ret)
			return ret;
		if (!e.is_dir)
			return -ENOTDIR;
		dir = e.dir_id;
		if (p->nabove == WS_DEPTH)
			return -ENAMETOOLONG;
		p->above[p->nabove++] = dir;
		c = slash + 1;
	}
}

/* Is the folder of @e one of those the path @p lies in */
static bool ws_above(const struct ws_path *p, const struct refs_entry *e)
{
	u32 i;

	for (i = 0; e->is_dir && i < p->nabove; i++)
		if (p->above[i] == e->dir_id)
			return true;
	return false;
}

/*
 * The entry of a parsed path, and in @p its name as the folder has it: an
 * open file is found again by that name, whatever the case of the path
 */
static int ws_find(struct ws *s, struct ws_path *p, struct refs_entry *e,
		   u8 *stored)
{
	int ret = ws_lookup(s, p->pdir, p->n16, p->units, e, stored, false);

	if (!ret && e->name && e->name_len == p->units)
		memcpy(p->n16, e->name, 2U * p->units);
	return ret;
}

/* The path and its entry (-ENOENT when it has none) */
static int ws_get(struct ws *s, const char *path, struct ws_path *p,
		  struct refs_entry *e, u8 *stored)
{
	int ret = ws_parent(s, path, p);

	if (ret)
		return ret;
	if (p->root) {
		memset(e, 0, sizeof(*e));
		e->is_dir = true;
		e->dir_id = REFS_NS_ROOT;
		return 0;
	}
	return ws_find(s, p, e, stored);
}

static bool same_name(u64 da, const u8 *a, u16 ua, u64 db, const u8 *b,
		      u16 ub)
{
	return da == db && ua == ub && !memcmp(a, b, 2U * ua);
}

static struct ws_file *ws_file_of(struct ws *s, u64 fdir, u64 fnum)
{
	u32 i;

	for (i = 0; i < WS_MAXF; i++)
		if (s->files[i].used && s->files[i].fdir == fdir &&
		    s->files[i].fnum == fnum)
			return &s->files[i];
	return NULL;
}

/* An open file for the entry @e of @p (a second handle shares it) */
static struct ws_file *ws_file_open(struct ws *s, const struct ws_path *p,
				    const struct refs_entry *e)
{
	struct ws_file *f;
	u64 fdir, fnum;
	u32 i;

	refs_entry_key(e, &fdir, &fnum);
	f = ws_file_of(s, fdir, fnum);
	if (f)
		return f;
	for (i = 0; i < WS_MAXF && s->files[i].used; i++)
		;
	if (i == WS_MAXF)
		return NULL;
	f = &s->files[i];
	memset(f, 0, sizeof(*f));
	f->used = true;
	f->fdir = fdir;
	f->fnum = fnum;
	f->pdir = p->pdir;
	memcpy(f->name, p->n16, 2U * p->units);
	f->units = p->units;
	f->links = e->rec.link_count ? e->rec.link_count : 1;
	return f;
}

static void ws_file_put(struct ws_file *f)
{
	if (f->open)
		f->open--;
	if (!f->open && !f->pending)
		f->used = false;
}

/* A new handle on @f in slot @slot (-1: any free one) */
static struct ws_handle *ws_hnew(struct ws *s, struct ws_file *f, int slot)
{
	struct ws_handle *h = NULL;
	struct refs_wns_ctx c;
	int i;

	if (slot >= 0 && slot < WS_MAXH && !s->h[slot].used)
		h = &s->h[slot];
	for (i = WS_MAXH - 1; !h && slot < 0 && i >= 0; i--)
		if (!s->h[i].used)
			h = &s->h[i];
	if (!h)
		return NULL;
	memset(h, 0, sizeof(*h));
	h->used = true;
	h->f = f;
	f->open++;
	/* the open period (F-USN-010, refs-fuse's wr_hopen()) */
	ws_ctx(s, &c, NULL);
	if (refs_wns_hperiods(&c)) {
		bool one = f->links <= 1 && f->units;

		refs_wns_hopen(&c, f->fdir, f->fnum, f->pdir,
			       one ? f->name : NULL, one ? f->units : 0, &h->wh);
	}
	return h;
}

/* The last close of a handle, as refs-fuse's wr_release() */
static int ws_release(struct ws *s, struct ws_handle *h)
{
	u8 n16[2 * REFS_NS_NAME_MAX];
	struct ws_file *n = h->f;
	struct refs_wns_ctx c;
	u64 dir = 0;
	u16 units = 0;
	int ret = 0;

	h->used = false;
	if (refs_wsess_check(&s->w)) {
		refs_wpend_hput(&s->w.pend, &h->wh);
		ws_file_put(n);
		return 0;
	}
	if (h->wh.f) {
		struct refs_wns_hgone g;

		do {
			ws_ctx(s, &c, NULL);
			ret = refs_wns_hclose(s->w.tx, &c, &h->wh, s->now, &g);
		} while (ws_again(s, ret));
		refs_wpend_hput(&s->w.pend, &h->wh);
		if (!ret && g.removed &&
		    same_name(n->pdir, n->name, n->units, g.dir_id, g.name,
			      g.units))
			n->units = 0;
		if (!ret && g.final)
			n->pending = true;
		ret = ws_post(s, ret == -EOPNOTSUPP ? 0 : ret, 0);
		if (ret) {
			ws_file_put(n);
			return ret;
		}
	}
	if (n->pending && n->open == 1) {
		ret = refs_wpend_drop(&s->w.pend, n->fdir, n->fnum, &dir, n16,
				      &units);
		n->pending = false;
		if (ret) {
			ws_file_put(n);
			return ret;
		}
		n->open--;
		do {
			ws_ctx(s, &c, NULL);
			c.usn_open_delete = true;
			refs_wsess_margin_use(&s->w, true);
			ret = refs_wns_unlink(s->w.tx, &c, dir, n16, units,
					      s->now);
			refs_wsess_margin_use(&s->w, false);
		} while (ws_again(s, ret));
		n->open++;
		ret = ws_post(s, ret, 0);
		/* not built yet: hidden and held until the unmount (spec 038) */
		if (ret == -EOPNOTSUPP &&
		    !refs_wpend_add(&s->w.pend, dir, n16, units, n->fdir,
				    n->fnum))
			n->pending = true;
		if (!ret)
			n->gone = true;
		ws_file_put(n);
		return ret;
	}
	if (s->w.usn && h->uh.reasons && !n->gone && n->units) {
		do {
			ws_ctx(s, &c, &h->uh);
			ret = refs_wns_usn_close(s->w.tx, &c, n->pdir, n->name,
						 n->units, s->now);
		} while (ws_again(s, ret));
		ret = ws_post(s, ret, 0);
	}
	ws_file_put(n);
	return ret;
}

/* The read-only attribute of a file stops its changes (refs-fuse wr_ro) */
static int ws_ro(const struct refs_entry *e)
{
	return refs_wns_ro_file(e->is_dir, e->rec.attributes) ? -EPERM : 0;
}

/* The current entry of an open file, by its name (hidden or not) */
static int ws_fentry(struct ws *s, struct ws_file *f, struct refs_entry *e,
		     u8 *stored)
{
	if (!f->units || f->gone)
		return -ENOENT;
	return ws_lookup(s, f->pdir, f->name, f->units, e, stored, true);
}

/* @len bytes of content at @off of the file of handle @h */
static int ws_put_data(struct ws *s, struct ws_handle *h, const char *key,
		       const char *seed, u64 off, u64 len, bool zero)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct ws_file *f = h->f;
	struct refs_wns_ctx c;
	struct refs_entry e;
	int ret;

	while (len) {
		u32 n = len < WS_CHUNK ? (u32)len : WS_CHUNK;

		ret = refs_wsess_check(&s->w);
		if (!ret)
			ret = ws_fentry(s, f, &e, stored);
		if (!ret)
			ret = ws_ro(&e);
		if (!ret)
			ret = ws_space_file(s, &e.rec, off + n, n);
		if (ret)
			return ret;
		if (zero)
			memset(s->buf, 0, n);
		else
			s->content(seed, key, off, s->buf, n);
		do {
			ws_ctx(s, &c, &h->uh);
			ret = refs_wns_write(s->w.tx, &c, f->pdir, f->name,
					     f->units, off, s->buf, n, s->now);
		} while (ws_again(s, ret));
		ret = ws_post(s, ret, n);
		if (ret)
			return ret;
		off += n;
		len -= n;
	}
	return 0;
}

/* The size of the file of @h or of a path, refs-fuse's wr_setsize() */
static int ws_setsize(struct ws *s, struct ws_file *f, struct ws_handle *h,
		      u64 size)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	int ret = ws_fentry(s, f, &e, stored);

	if (!ret)
		ret = ws_ro(&e);
	if (!ret && size > e.rec.size)
		ret = ws_space_file(s, &e.rec, size, 0);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, h ? &h->uh : NULL);
		refs_wsess_margin_use(&s->w, size < e.rec.size);
		ret = refs_wns_setsize(s->w.tx, &c, f->pdir, f->name, f->units,
				       size, s->now);
		refs_wsess_margin_use(&s->w, false);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

static int key_of(const char *path, const char *stream, char *out,
		  size_t len)
{
	int n = snprintf(out, len, "%s%s%s", path + 1, stream ? ":" : "",
			 stream ? stream : "");

	return n < 0 || (size_t)n >= len ? -ENAMETOOLONG : 0;
}

/* open(2) of an existing file for writing: a handle, @trunc as O_TRUNC */
static int ws_open(struct ws *s, const char *path, bool trunc,
		   struct ws_handle **out)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	struct ws_path p;
	struct ws_file *f;
	struct ws_handle *h;
	int ret = ws_get(s, path, &p, &e, stored);

	*out = NULL;
	if (ret)
		return ret;
	if (e.is_dir)
		return -EISDIR;
	ret = ws_ro(&e);
	if (ret)
		return ret;
	f = ws_file_open(s, &p, &e);
	if (!f)
		return -EMFILE;
	h = ws_hnew(s, f, -1);
	if (!h) {
		ws_file_put(f);
		return -EMFILE;
	}
	if (trunc && e.rec.size) {
		ret = ws_setsize(s, f, h, 0);
		if (ret) {
			ws_release(s, h);
			return ret;
		}
	}
	*out = h;
	return 0;
}

/* open(2) with O_CREAT | O_EXCL: the new file and a handle */
static int ws_create(struct ws *s, const char *path, struct ws_handle **out)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wusn_hctx uh = {};
	struct refs_wns_new nw = {};
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	struct ws_file *f;
	int ret = ws_parent(s, path, &p);

	*out = NULL;
	if (!ret && p.root)
		ret = -EEXIST;
	if (ret)
		return ret;
	ret = ws_find(s, &p, &e, stored);
	if (!ret)
		return -EEXIST;
	if (ret != -ENOENT)
		return ret;
	ret = ws_space(s, 0);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, &uh);
		ret = refs_wns_create(s->w.tx, &c, p.pdir, p.n16, p.units,
				      s->now, &nw);
	} while (ws_again(s, ret));
	ret = ws_post(s, ret, 0);
	if (ret)
		return ret;
	memset(&e, 0, sizeof(e));
	e.dir_id = p.pdir;
	e.file_number = nw.number;
	e.rec.link_count = 1;
	f = ws_file_open(s, &p, &e);
	*out = f ? ws_hnew(s, f, -1) : NULL;
	if (!*out) {
		if (f)
			ws_file_put(f);
		return -EMFILE;
	}
	(*out)->uh = uh;
	return 0;
}

static int op_mkdir(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	u64 id = 0;
	int ret = ws_parent(s, op->path, &p);

	if (!ret && p.root)
		ret = -EEXIST;
	if (ret)
		return ret;
	ret = ws_find(s, &p, &e, stored);
	if (!ret)
		return -EEXIST;
	if (ret != -ENOENT)
		return ret;
	ret = ws_space(s, 0);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_mkdir(s->w.tx, &c, &s->w.ids, p.pdir, p.n16,
				     p.units, s->now, &id);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

static int op_remove(struct ws *s, const char *path, bool dir);

static int op_create(struct ws *s, const struct ws_op *op)
{
	struct ws_handle *h;
	char key[1024];
	int ret = key_of(op->path, NULL, key, sizeof(key));

	if (!ret)
		ret = ws_create(s, op->path, &h);
	if (ret)
		return ret;
	ret = ws_put_data(s, h, key, op->seed, 0, op->a, false);
	ws_release(s, h);
	/* refused for space: the file goes again (as the kernel's runner) */
	if (ret == -ENOSPC && !op_remove(s, op->path, false))
		return -ENOSPC;
	return ret;
}

static int op_write(struct ws *s, const struct ws_op *op)
{
	struct ws_handle *h;
	char key[1024];
	u64 off = op->a;
	int ret = key_of(op->path, NULL, key, sizeof(key));

	if (ret)
		return ret;
	if (op->via >= 0) {
		if (op->via >= WS_MAXH || !s->h[op->via].used)
			return -EBADF;
		h = &s->h[op->via];
	} else {
		ret = ws_open(s, op->path, op->kind == WS_OVERWRITE, &h);
		if (ret)
			return ret;
	}
	if (op->kind == WS_APPEND) {
		u8 stored[2 * REFS_NS_NAME_MAX];
		struct refs_entry e;

		ret = ws_fentry(s, h->f, &e, stored);
		off = e.rec.size;
	}
	if (!ret)
		ret = ws_put_data(s, h, key, op->seed,
				  op->kind == WS_OVERWRITE ? 0 : off,
				  op->kind == WS_WRITE ? op->b : op->a, false);
	if (op->via < 0)
		ws_release(s, h);
	return ret;
}

/* fallocate(2): FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE */
#define WS_PUNCH_MODE	3

static int op_punch(struct ws *s, const struct ws_op *op);

/* truncate(2), ftruncate(2) through a handle, fallocate(2) mode 0 */
static int op_size(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct ws_handle *h = NULL;
	struct ws_file *f, tmp;
	struct refs_entry e;
	struct ws_path p;
	int ret;

	if (op->kind == WS_FALLOC && !op->a)
		return -EINVAL;
	if (op->via >= 0) {
		if (op->via >= WS_MAXH || !s->h[op->via].used)
			return -EBADF;
		/* through an open file the mode is refused first (refs-fuse) */
		if (op->kind == WS_FALLOC && op->c)
			return -EOPNOTSUPP;
		h = &s->h[op->via];
		f = h->f;
		ret = ws_fentry(s, f, &e, stored);
		if (ret)
			return ret;
	} else {
		ret = ws_get(s, op->path, &p, &e, stored);
		if (ret)
			return ret;
		if (e.is_dir)
			return -EISDIR;
		ret = ws_ro(&e);	/* the open for writing */
		if (ret)
			return ret;
		if (op->kind == WS_FALLOC && op->c == WS_PUNCH_MODE &&
		    s->w.vol->vbr.v1x) {
			const struct ws_op hole = { .kind = WS_PUNCH,
						    .path = op->path, .b = op->a };

			return op_punch(s, &hole);
		}
		if (op->kind == WS_FALLOC && op->c)
			return -EOPNOTSUPP;	/* punch hole and the rest (035) */
		/* truncate(2) by path: no handle, the file not open */
		memset(&tmp, 0, sizeof(tmp));
		refs_entry_key(&e, &tmp.fdir, &tmp.fnum);
		tmp.pdir = p.pdir;
		memcpy(tmp.name, p.n16, 2U * p.units);
		tmp.units = p.units;
		f = &tmp;
	}
	if (op->kind == WS_FALLOC) {
		ret = ws_ro(&e);
		if (!ret && op->a > e.rec.size)
			ret = ws_setsize(s, f, h, op->a);
	} else {
		ret = ws_setsize(s, f, h, op->a);
	}
	return ret;
}

/* fallocate(2) PUNCH_HOLE | KEEP_SIZE by path (spec 052 FR-009) */
static int op_punch(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	int ret = ws_get(s, op->path, &p, &e, stored);

	if (!ret && e.is_dir)
		ret = -EISDIR;
	if (!ret)
		ret = ws_ro(&e);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_punch(s->w.tx, &c, p.pdir, p.n16, p.units,
				     op->a, op->b, s->now);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

/* system.refs_integrity by path (2.4, F-WR-075), and the sparse flag (1.x) */
static int op_integ(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	int ret = ws_get(s, op->path, &p, &e, stored);

	if (!ret && e.is_dir)
		ret = -EISDIR;
	if (!ret && op->a > 1)
		ret = -EINVAL;
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		ret = (op->kind == WS_SPFLAG ? refs_wns_sparse : refs_wns_integrity)
			(s->w.tx, &c, p.pdir, p.n16, p.units, op->a == 1, s->now);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

/* Row @key of table @tbl as the open transaction has it: its @len bytes and flags */
static int row_get(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		   const struct refs_pageref *root, const u8 *key, u16 klen, u8 *val,
		   u32 max, u32 *len, u16 *flags)
{
	struct refs_tree_step *st = calloc(REFS_MAX_DEPTH, sizeof(*st));
	struct refs_wnode leaf;
	u32 depth, pos;
	bool found;
	int ret;

	if (!st)
		return -ENOMEM;
	ret = refs_wtx_path(tx, tbl, root, key, klen, st, REFS_MAX_DEPTH, &depth, &found);
	if (!ret)
		ret = refs_wtx_load(tx, tbl, &st[depth - 1].ref, depth == 1, &leaf);
	free(st);
	if (ret)
		return ret;
	ret = refs_wnode_search(&leaf, key, klen, &pos, &found);
	if (!ret && (!found || leaf.rows[pos].val_len > max))
		ret = -ENOENT;
	if (!ret) {
		*len = leaf.rows[pos].val_len;
		*flags = leaf.rows[pos].flags;
		memcpy(val, leaf.rows[pos].val, *len);
	}
	refs_wnode_release(&leaf);
	return ret;
}

/**
 * ws_low_rows() - the row counts of a 1.x file's record as Windows leaves them
 * @s: the session
 * @path: the file
 * @rec: the count at +0x20 of the record's first root
 * @tab: that of the stream table of its data, when it is in the record
 *
 * Both are hints that no reader and no checker may trust: Windows does not count
 * the rows it found at a mount, but takes them off, so they go below 0
 * (F-V1X-045 (b)). Nothing else changes.
 *
 * Return: 0 or a negative errno; -EOPNOTSUPP on 3.x and for a folder.
 */
int ws_low_rows(struct ws *s, const char *path, u64 rec, u64 tab)
{
	u8 stored[2 * REFS_NS_NAME_MAX], key[4 + 2 * REFS_NS_NAME_MAX] = { 0x30, 0, 1 };
	u8 okey[REFS_OBJ_KEY_LEN], oval[256], *val;
	struct refs_row row = { .key = okey, .key_len = sizeof(okey), .val = oval };
	struct refs_wtx_tbl tbl = { .schema = 0x130 };
	const struct refs_wpolicy *pol;
	struct refs_wtree_tx ctx;
	struct refs_wns_ctx c;
	struct refs_object obj;
	struct refs_wtree wt;
	struct refs_entry e;
	struct refs_tree t;
	struct ws_path p;
	u16 klen, flags;
	u32 i, len;
	int ret;

	if (!s->w.vol->vbr.v1x)
		return -EOPNOTSUPP;
	ret = ws_get(s, path, &p, &e, stored);
	if (ret || e.is_dir)
		return ret ? ret : -EOPNOTSUPP;
	klen = 4 + 2 * p.units;
	memcpy(key + 4, p.n16, 2U * p.units);
	ws_ctx(s, &c, NULL);
	tbl.table_id = p.pdir;
	tbl.cmp = refs_ns_cmp_of(refs_wver_key(&s->w.vol->vbr), false);
	tbl.cmp_ctx = c.upcase;
	refs_wobj_key(okey, p.pdir);
	val = malloc(REFS_W1X_REC_LEN);
	ret = val ? refs_wobj_get(s->w.tx, p.pdir, oval, sizeof(oval), &row.val_len, NULL) :
		    -ENOMEM;
	if (!ret)
		ret = refs_obj_parse(&row, 0, &obj);
	if (!ret)
		ret = row_get(s->w.tx, &tbl, &obj.root, key, klen, val, REFS_W1X_REC_LEN,
			      &len, &flags);
	if (!ret && len < 0x320)
		ret = -EINVAL;
	if (!ret)
		ret = refs_wpolicy_get(refs_wver_key(&s->w.vol->vbr), &pol);
	if (!ret)
		ret = refs_wobj_tree_open(s->w.tx, &tbl, s->w.tx->cmap, &obj.root, pol, &t,
					  &wt, &ctx, c.upcase);
	if (ret)
		goto out;
	refs_put_le64(val + 0x20, rec);
	/* a root of schema 0x120 in the first root's rows */
	for (i = 0xA8; i < 0x320 - 0x88; i += 4)
		if (refs_le32(val + i) == 0x88 && refs_le32(val + i + 0x0C) == 0x120)
			refs_put_le64(val + i + 0x20, tab);
	ret = refs_wtree_update(&wt, key, klen, val, len, flags);
	if (!ret)
		ret = refs_wtree_store_obj(&wt, p.pdir);
	refs_wtree_close(&wt);
	ret = refs_wsess_done(&s->w, ret, 0);
out:
	free(val);
	return ret;
}

/* The first row of a record */
struct leaf_row {
	u8 buf[2048];
	u16 klen;
	u16 flags;
	u32 vlen;
};

static int leaf_first(void *ctx, const struct refs_row *row)
{
	struct leaf_row *l = ctx;

	if ((u32)row->key_len + row->val_len > sizeof(l->buf))
		return -E2BIG;
	memcpy(l->buf, row->key, row->key_len);
	memcpy(l->buf + row->key_len, row->val, row->val_len);
	l->klen = row->key_len;
	l->vlen = row->val_len;
	l->flags = row->flags;
	return REFS_ITER_STOP;
}

/**
 * ws_dir_leaf() - a folder's own record as a root over a leaf page
 * @s: the session
 * @path: the folder
 *
 * What a junction of 3.6 to 3.10 keeps on a volume upgraded to 3.14
 * (F-WR-138): no writer makes it there, the rows fit a 3.14 record.
 *
 * Return: 0 or a negative errno; -EEXIST when it has a leaf already.
 */
int ws_dir_leaf(struct ws *s, const char *path)
{
	const u32 ih = REFS_REC_IHDR_OFF;
	u8 stored[2 * REFS_NS_NAME_MAX], okey[REFS_WDIR_OWN_KEY_LEN], obj[256];
	struct refs_row row = { .val = obj }, name;
	struct refs_wtx_tbl tbl = { .schema = REFS_SCHEMA_DIRECTORY };
	struct refs_tree_step *st = NULL;
	const struct refs_wpolicy *pol;
	struct refs_wtree_tx ctx;
	struct refs_tree t = {}, dt;
	struct refs_wns_ctx c;
	struct refs_pageref root, ref;
	struct refs_object o;
	struct refs_wtree wt;
	struct refs_entry e;
	struct leaf_row l = {};
	struct ws_path p;
	u8 *val, idk[REFS_OBJ_KEY_LEN];
	u32 len, depth, ro, vo;
	bool found;
	u16 flags;
	int ret = ws_get(s, path, &p, &e, stored);

	if (ret || !e.is_dir)
		return ret ? ret : -ENOTDIR;
	refs_wdir_own_key(okey);
	refs_wobj_key(idk, e.dir_id);
	row.key = idk;
	row.key_len = sizeof(idk);
	ws_ctx(s, &c, NULL);
	tbl.table_id = e.dir_id;
	tbl.cmp = refs_ns_cmp_of(refs_wver_key(&s->w.vol->vbr), false);
	tbl.cmp_ctx = c.upcase;
	val = malloc(REFS_WREC_MAX);
	ret = val ? refs_wobj_get(s->w.tx, e.dir_id, obj, sizeof(obj), &row.val_len, NULL) :
		    -ENOMEM;
	if (!ret)
		ret = refs_obj_parse(&row, s->w.vol->vbr.clusters_per_page, &o);
	if (!ret)
		ret = row_get(s->w.tx, &tbl, &o.root, okey, sizeof(okey), val,
			      REFS_WREC_MAX, &len, &flags);
	if (!ret && val[ih + REFS_IHDR_LEVEL_OFF])
		ret = -EEXIST;
	if (!ret)
		ret = refs_wpolicy_get(refs_wver_key(&s->w.vol->vbr), &pol);
	if (ret)
		goto out;
	t.pc = s->w.tx->pc;
	t.cmap = s->w.tx->cmap;
	t.table_id = e.dir_id;
	t.emb = val;
	t.emb_len = len;
	t.cmp = refs_wns_rec_key_cmp;
	ret = refs_tree_iter(&t, leaf_first, &l, NULL);
	if (ret >= 0)
		ret = refs_wtree_open(&wt, &t, pol);
	if (ret)
		goto out;
	/* its first row again: with this flag no row stays in the root */
	name = (struct refs_row){ .key = l.buf, .key_len = l.klen,
				  .val = l.buf + l.klen, .val_len = l.vlen };
	wt.flags |= REFS_WTREE_EMB_LEAF;
	refs_wtree_emb_key(&wt, sizeof(okey));
	ret = refs_wtree_attach(&wt, &ctx, s->w.tx);
	if (!ret)
		ret = refs_wtree_delete(&wt, name.key, name.key_len);
	if (!ret)
		ret = refs_wtree_insert(&wt, name.key, name.key_len, name.val,
					name.val_len, l.flags);
	if (!ret && (!wt.emb || wt.emb_len > REFS_WREC_MAX))
		ret = -EIO;
	if (!ret) {
		len = wt.emb_len;
		memcpy(val, wt.emb, len);
	}
	refs_wtree_close(&wt);
	if (!ret && !val[ih + REFS_IHDR_LEVEL_OFF])
		ret = -EIO;
	if (!ret)
		ret = refs_wobj_tree_open(s->w.tx, &tbl, s->w.tx->cmap, &o.root, pol,
					  &dt, &wt, &ctx, c.upcase);
	if (ret)
		goto done;
	ret = refs_wtree_update(&wt, okey, sizeof(okey), val, len, flags);
	if (!ret)
		ret = refs_wtree_store_obj(&wt, e.dir_id);
	refs_wtree_close(&wt);
	/* the leaf's digest is known at the commit (rec_slots()) */
	st = calloc(REFS_MAX_DEPTH, sizeof(*st));
	if (!ret && !st)
		ret = -ENOMEM;
	if (!ret)
		ret = refs_wobj_get(s->w.tx, e.dir_id, obj, sizeof(obj), &row.val_len,
				    NULL);
	if (!ret)
		ret = refs_obj_parse(&row, s->w.vol->vbr.clusters_per_page, &o);
	root = o.root;
	if (!ret)
		ret = refs_wtx_path(s->w.tx, &tbl, &root, okey, sizeof(okey), st,
				    REFS_MAX_DEPTH, &depth, &found);
	if (!ret) {
		ro = ih + refs_le16(val + ih + refs_le32(val + ih +
							 REFS_IHDR_KIDX_START_OFF));
		vo = ro + refs_le16(val + ro + REFS_ROW_VAL_OFF_OFF);
		ret = refs_pageref_parse(val + vo, REFS_REF_ROW_SIZE, REFS_REF_ROW_SIZE,
					 s->w.vol->vbr.clusters_per_page, &ref);
	}
	if (!ret)
		ret = refs_wtx_slot(s->w.tx, e.dir_id, &st[depth - 1].ref, okey,
				    sizeof(okey), vo, &ref, false);
done:
	ret = refs_wsess_done(&s->w, ret, 0);
out:
	free(st);
	free(val);
	return ret;
}

static int op_sparse(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct ws_handle *h = NULL;
	struct refs_entry e;
	struct ws_path p;
	const char *z = op->zeros;
	char key[1024];
	bool exists;
	int ret = key_of(op->path, NULL, key, sizeof(key));

	if (!ret)
		ret = ws_get(s, op->path, &p, &e, stored);
	if (ret && ret != -ENOENT)
		return ret;
	exists = !ret;
	if (exists) {
		ret = ws_open(s, op->path, false, &h);
		if (!ret)
			ret = ws_setsize(s, h->f, h, op->a);
	} else {
		ret = ws_create(s, op->path, &h);
		if (!ret)
			ret = ws_put_data(s, h, key, op->seed, 0, op->a, false);
	}
	if (!h)
		return ret;
	/* no punch hole: the ranges written as zeros (run-step.py's fallback) */
	while (!ret && z && *z && strcmp(z, "-")) {
		char *end;
		u64 off = strtoull(z, &end, 10), len = 0;

		if (*end == ',')
			len = strtoull(end + 1, &end, 10);
		ret = ws_put_data(s, h, key, op->seed, off, len, true);
		z = *end == ';' ? end + 1 : end;
	}
	ws_release(s, h);
	/*
	 * refused for space: a new file goes again, as op_create()'s; and
	 * where the zeros are not supported (1.x: checksums and a journal)
	 */
	if ((ret == -ENOSPC || ret == -EOPNOTSUPP) && !exists)
		op_remove(s, op->path, false);
	return ret;
}

/* rename(2) and renameat2(2): refs-fuse's op_rename() after the VFS */
static int op_rename(struct ws *s, const struct ws_op *op)
{
	u8 so[2 * REFS_NS_NAME_MAX], st[2 * REFS_NS_NAME_MAX];
	struct refs_entry e, t;
	struct refs_wns_ctx c;
	struct ws_path p, np;
	bool target;
	u32 i;
	/*
	 * the order of the VFS (do_renameat2()): both parents first
	 * (filename_parentat()), then "/" at either end, then the source
	 */
	int ret = ws_parent(s, op->path, &p);

	if (ret)
		return ret;
	ret = ws_parent(s, op->dst, &np);
	if (ret)
		return ret;
	if (p.root || np.root)
		return -EBUSY;
	ret = ws_find(s, &p, &e, so);
	if (ret)
		return ret;
	if (op->a & WS_EXCHANGE) {
		struct refs_file_id a, b;

		/* the VFS needs both ends; one file under both: nothing */
		ret = ws_lookup(s, np.pdir, np.n16, np.units, &t, st, false);
		if (ret)
			return ret;
		refs_entry_id(&e, &a);
		refs_entry_id(&t, &b);
		if (t.is_dir == e.is_dir && a.dir == b.dir &&
		    a.number == b.number && a.moved == b.moved)
			return 0;
		return -EINVAL;		/* refused (034) */
	}
	if (op->a & ~(u64)WS_NOREPLACE)
		return -EINVAL;
	/* a folder into itself (the VFS), whatever the case of the paths */
	if (ws_above(&np, &e))
		return -EINVAL;
	ret = ws_lookup(s, np.pdir, np.n16, np.units, &t, st, false);
	if (ret && ret != -ENOENT)
		return ret;
	target = !ret;
	if (target && (op->a & WS_NOREPLACE))
		return -EEXIST;		/* the VFS, before the rest */
	/* the same file under both names: nothing to do (the VFS) */
	if (target && t.is_dir == e.is_dir) {
		struct refs_file_id a, b;

		refs_entry_id(&e, &a);
		refs_entry_id(&t, &b);
		if (a.dir == b.dir && a.number == b.number &&
		    a.moved == b.moved)
			return 0;
	}
	/* a target that is an ancestor of the source: lock_rename()'s trap */
	if (target && ws_above(&p, &t))
		return -ENOTEMPTY;
	if (target && e.is_dir && !t.is_dir)
		return -ENOTDIR;
	if (target && !e.is_dir && t.is_dir)
		return -EISDIR;
	if (target && refs_wns_ro_del(t.rec.attributes))
		return -EPERM;		/* F-WR-120 */
	ret = refs_wsess_check(&s->w);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		refs_wsess_margin_use(&s->w, true);
		ret = p.pdir == np.pdir ?
		      refs_wns_rename(s->w.tx, &c, p.pdir, p.n16, p.units,
				      np.n16, np.units, s->now) :
		      refs_wns_move(s->w.tx, &c, p.pdir, p.n16, p.units,
				    np.pdir, np.n16, np.units, s->now);
		refs_wsess_margin_use(&s->w, false);
	} while (ws_again(s, ret));
	ret = ws_post(s, ret, 0);
	if (ret)
		return ret;
	/* an open file renamed keeps its handles (refs-fuse moves its node) */
	for (i = 0; i < WS_MAXF; i++) {
		struct ws_file *f = &s->files[i];

		if (!f->used || !same_name(f->pdir, f->name, f->units, p.pdir,
					   p.n16, p.units))
			continue;
		f->pdir = np.pdir;
		memcpy(f->name, np.n16, 2U * np.units);
		f->units = np.units;
		/* 3.4: a move gives the file its original file ID (F-REC-023) */
		if (!ws_lookup(s, np.pdir, np.n16, np.units, &t, st, true))
			refs_entry_key(&t, &f->fdir, &f->fnum);
	}
	return 0;
}

static int op_link(struct ws *s, const struct ws_op *op)
{
	u8 so[2 * REFS_NS_NAME_MAX], st[2 * REFS_NS_NAME_MAX];
	struct refs_entry e, t;
	struct refs_wns_ctx c;
	struct ws_path p, np;
	int ret = ws_get(s, op->path, &p, &e, so);

	if (ret)
		return ret;
	ret = ws_parent(s, op->dst, &np);
	if (!ret && np.root)
		ret = -EEXIST;
	if (ret)
		return ret;
	ret = ws_lookup(s, np.pdir, np.n16, np.units, &t, st, false);
	if (!ret)
		return -EEXIST;
	if (ret != -ENOENT)
		return ret;
	if (e.is_dir)
		return -EPERM;	/* the VFS, after the names */
	ret = refs_wsess_check(&s->w);
	if (!ret)
		ret = ws_space(s, 0);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_link(s->w.tx, &c, p.pdir, p.n16, p.units,
				    np.pdir, np.n16, np.units, s->now);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

/* unlink(2) and rmdir(2): refs-fuse's wr_remove() */
static int op_remove(struct ws *s, const char *path, bool dir)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_file *n;
	struct ws_path p;
	u64 fdir, fnum;
	bool held = false, pending = false;
	int ret = ws_get(s, path, &p, &e, stored);

	if (!ret && p.root)
		ret = -EBUSY;
	if (ret)
		return ret;
	if (e.is_dir != dir)
		return dir ? -ENOTDIR : -EISDIR;
	if (refs_wns_ro_del(e.rec.attributes))
		return -EPERM;		/* F-WR-120 */
	/* the kernel's and refs-fuse's gate of every change */
	ret = refs_wsess_check(&s->w);
	if (ret)
		return ret;
	refs_entry_key(&e, &fdir, &fnum);
	n = dir ? NULL : ws_file_of(s, fdir, fnum);
	if (n && !n->open)
		n = NULL;
	ws_ctx(s, &c, NULL);
	if (n && refs_wns_hheld(&c, n->fdir, n->fnum, p.pdir, p.n16,
				p.units)) {
		/* 3.7 with the journal: the name stays until the last close */
		do {
			ws_ctx(s, &c, NULL);
			ret = refs_wns_hhide(s->w.tx, &c, n->fdir, n->fnum,
					     p.pdir, p.n16, p.units, s->now);
		} while (ws_again(s, ret));
		held = !ret;
	} else if (n && (!refs_wns_hperiods(&c) ||
			 e.rec.link_count <= 1)) {
		/* hide now, delete at the last close (FR-013, F-USN-009) */
		do {
			ws_ctx(s, &c, NULL);
			c.usn_open_delete = true;
			c.check_only = true;
			ret = refs_wns_unlink(s->w.tx, &c, p.pdir, p.n16,
					      p.units, s->now);
		} while (ws_again(s, ret));
		ws_ctx(s, &c, NULL);
		if (!ret && s->w.usn)
			ret = refs_wns_usn_hide(s->w.tx, &c, p.pdir, p.n16,
						p.units, s->now);
		if (!ret)
			ret = refs_wpend_add(&s->w.pend, p.pdir, p.n16, p.units,
					     n->fdir, n->fnum);
		if (!ret) {
			n->pending = true;
			pending = true;
		}
	} else {
		do {
			ws_ctx(s, &c, NULL);
			refs_wsess_margin_use(&s->w, true);
			ret = dir ? refs_wns_rmdir(s->w.tx, &c, p.pdir, p.n16,
						   p.units, s->now) :
				    refs_wns_unlink(s->w.tx, &c, p.pdir, p.n16,
						    p.units, s->now);
			refs_wsess_margin_use(&s->w, false);
		} while (ws_again(s, ret));
	}
	ret = ws_post(s, ret, 0);
	if (!ret && n && !held && !pending &&
	    same_name(n->pdir, n->name, n->units, p.pdir, p.n16, p.units))
		n->units = 0;
	return ret;
}

/* the attributes "pinned" and "unpinned" */
#define WS_ATTR_PIN	0x180000U

static int op_attr(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	u32 nattr;
	int ret = ws_get(s, op->path, &p, &e, stored);

	if (!ret && p.root)
		ret = -EPERM;	/* the root has no name to change it by */
	if (ret)
		return ret;
	nattr = e.rec.attributes;
	if (op->kind == WS_SETATTR) {
		/* chmod(2): as the kernel runner, a- or u+w of the shown mode */
		u16 shown = e.is_dir ? 0755 :
			    (e.rec.attributes & 0x1) ? 0444 : 0644;
		u16 mode = op->a ? shown & 07555 : (shown & 07777) | 0200;

		ret = refs_wns_chmod_attr(e.is_dir, e.rec.attributes, shown,
					  mode, &nattr);
		if (ret || nattr == e.rec.attributes)
			return ret;
	} else {
		/* system.dos_attrib: the low byte (FR-012 of 037); */
		/* system.ntfs_attrib: the pinned bits (057 FR-043) */
		nattr = (e.rec.attributes & ~0xFFU) | (u8)op->a |
			((u32)op->a & WS_ATTR_PIN);
	}
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_setattr(s->w.tx, &c, p.pdir, p.n16, p.units,
				       nattr, s->now);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

#define FILETIME_UNIX	116444736000000000ULL

static int op_settime(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	u64 at = op->a / 100 + FILETIME_UNIX, wt = op->b / 100 + FILETIME_UNIX;
	int ret = ws_get(s, op->path, &p, &e, stored);

	if (ret)
		return ret;
	if (p.root)
		return 0;	/* refs-fuse: the root's times as shown */
	ret = ws_ro(&e);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_settimes(s->w.tx, &c, p.pdir, p.n16, p.units,
					NULL, op->b != ~0ULL ? &wt : NULL,
					op->a != ~0ULL ? &at : NULL, s->now);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

/* what a step may ask for on 1.x, over the 128 KiB a stream can have */
#define WS_STREAM_1X_MAX	0x100000U

static int op_xattr(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX], sn[2 * REFS_NS_NAME_MAX];
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	char key[1024];
	u16 su = 0;
	u8 *data = NULL;
	int ret = ws_get(s, op->path, &p, &e, stored);

	if (!ret && p.root)
		ret = -EPERM;
	if (!ret)
		ret = ws_name(op->stream, strlen(op->stream), sn, &su);
	if (!ret)
		ret = ws_ro(&e);
	/* 1.x: the writer has a limit of its own (057 FR-042) */
	if (!ret && op->kind == WS_XSET && op->a > REFS_MAP_XATTR_MAX &&
	    (!s->w.vol->vbr.v1x || op->a > WS_STREAM_1X_MAX))
		ret = -E2BIG;
	if (!ret && op->kind == WS_XSET)
		ret = key_of(op->path, op->stream, key, sizeof(key));
	/* a folder is the writer's refusal, also on a full volume */
	if (!ret && op->kind == WS_XSET && !e.is_dir)
		ret = ws_space(s, op->a);
	if (ret)
		return ret;
	if (op->kind == WS_XSET) {
		data = malloc(op->a ? op->a : 1);
		if (!data)
			return -ENOMEM;
		s->content(op->seed, key, 0, data, op->a);
	}
	do {
		ws_ctx(s, &c, NULL);
		ret = op->kind == WS_XSET ?
		      refs_wns_stream_write(s->w.tx, &c, p.pdir, p.n16, p.units,
					    sn, su, data, (u32)op->a, s->now) :
		      refs_wns_stream_delete(s->w.tx, &c, p.pdir, p.n16,
					     p.units, sn, su, s->now);
	} while (ws_again(s, ret));
	free(data);
	ret = ws_post(s, ret, op->kind == WS_XSET ? op->a : 0);
	return ret == -ENOENT && op->kind == WS_XDEL ? -ENODATA : ret;
}

/*
 * system.refs_ea.<NAME> (spec 050): setxattr of SIZE content bytes (0:
 * an empty value, which removes) with the flags in @op->c, or
 * removexattr, as refs-fuse makes them
 */
static int op_ea(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wea_op eo = {};
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	char key[1024];
	u8 *data = NULL;
	int ret = ws_get(s, op->path, &p, &e, stored);

	if (!ret && p.root)
		ret = -EPERM;
	if (!ret && (!op->stream || !*op->stream))
		ret = -EINVAL;
	if (!ret && op->kind == WS_EASET && op->a > REFS_WEA_VAL_MAX)
		ret = -E2BIG;
	if (!ret && op->kind == WS_EASET)
		ret = key_of(op->path, op->stream, key, sizeof(key));
	if (!ret && op->kind == WS_EASET)
		ret = ws_space(s, op->a);
	if (ret)
		return ret;
	if (op->kind == WS_EASET && op->a) {
		data = malloc(op->a);
		if (!data)
			return -ENOMEM;
		s->content(op->seed, key, 0, data, op->a);
	}
	eo.name = (const u8 *)op->stream;
	eo.nlen = strlen(op->stream);
	eo.val = data;
	eo.vlen = data ? (u32)op->a : 0;
	eo.xflags = op->kind == WS_EASET ? (unsigned int)op->c : 0;
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_ea_set(s->w.tx, &c, p.pdir, p.n16, p.units, &eo,
				      1, s->now);
	} while (ws_again(s, ret));
	free(data);
	return ws_post(s, ret, op->kind == WS_EASET ? op->a : 0);
}

static int op_hold(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	struct ws_file *f;
	struct ws_path p;
	int ret;

	if (op->via < 0 || op->via >= WS_MAXH || s->h[op->via].used)
		return -EBADF;
	ret = ws_get(s, op->path, &p, &e, stored);
	if (ret)
		return ret;
	if (e.is_dir)
		return -EISDIR;
	ret = ws_ro(&e);
	if (ret)
		return ret;
	f = ws_file_open(s, &p, &e);
	if (!f)
		return -EMFILE;
	if (!ws_hnew(s, f, op->via)) {
		ws_file_put(f);
		return -EMFILE;
	}
	return 0;
}

/*
 * system.refs_reparse (spec 051): rpset writes a buffer of the entry's own
 * tag (its GUID kept for a non-Microsoft tag) with SIZE content bytes as
 * its data, on an entry without one a new reparse point of GUID-form tag
 * 0x80001234 with a zero GUID (F-WR-134 R-1); rpdel removes the reparse
 * point, as refs-fuse makes them
 */
#define WS_RP_NEW_TAG	0x80001234u

static int op_rp(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_reparse rp = {};
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	u32 hdr = REFS_WRP_HDR, len = 0;
	u8 *buf = NULL;
	int ret = ws_get(s, op->path, &p, &e, stored);

	if (!ret && p.root)
		ret = -EPERM;
	if (ret)
		return ret;
	if (op->kind == WS_RPSET) {
		ret = refs_reparse_read(s->w.ns, &e, &rp);
		/* made in the open transaction: not on the volume yet */
		if (ret == -ENOENT)
			ret = ws_commit(s) ? -EIO :
			      refs_reparse_read(s->w.ns, &e, &rp);
		if (ret == -ENODATA) {
			rp.tag = WS_RP_NEW_TAG;	/* a new reparse point: R-1 */
			ret = 0;
		}
		if (!ret && !(rp.tag & REFS_TAG_MICROSOFT))
			hdr += REFS_WRP_GUID;
		if (!ret && (op->a > 0xFFFF || hdr + op->a > REFS_WRP_MAX))
			ret = -E2BIG;
		if (!ret) {
			len = hdr + (u32)op->a;
			buf = calloc(1, len);
			if (!buf)
				ret = -ENOMEM;
		}
		if (ret) {
			refs_reparse_free(&rp);
			return ret;
		}
		refs_put_le32(buf, rp.tag);
		refs_put_le16(buf + 4, (u16)op->a);
		if (rp.guid)
			memcpy(buf + REFS_WRP_HDR, rp.guid, REFS_WRP_GUID);
		s->content(op->seed, op->path + 1, 0, buf + hdr, op->a);
		refs_reparse_free(&rp);
	}
	ret = ws_space(s, len);
	if (ret) {
		free(buf);
		return ret;
	}
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_reparse_set(s->w.tx, &c, p.pdir, p.n16, p.units,
					   buf, len, s->now);
	} while (ws_again(s, ret));
	free(buf);
	return ws_post(s, ret, 0);
}

/*
 * slink P TARGET: symlink(2) as the kernel's refs_kns_symlink() writes it
 * (spec 051 FR-011): a relative target of Windows' name rules is a
 * Windows symbolic link, every other target LX_SYMLINK
 */
static int op_slink(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_new nw = {};
	size_t len = strlen(op->dst);
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	u32 blen = 0, tag;
	u8 *buf;
	int ret;

	if (!len)
		return -ENOENT;
	if (len > REFS_WRP_LX_TARGET_MAX)
		return -ENAMETOOLONG;
	tag = refs_wrp_link_form((const u8 *)op->dst, len);
	if (!tag)
		return -EINVAL;
	ret = ws_parent(s, op->path, &p);
	if (!ret && p.root)
		ret = -EEXIST;
	if (!ret)
		ret = ws_find(s, &p, &e, stored);
	if (!ret)
		return -EEXIST;
	if (ret != -ENOENT)
		return ret;
	ret = ws_space(s, 0);
	if (ret)
		return ret;
	buf = malloc(REFS_WRP_MAX);
	if (!buf)
		return -ENOMEM;
	if (tag == REFS_TAG_SYMLINK)
		ret = refs_wrp_build_win_link((const u8 *)op->dst, len, buf,
					      REFS_WRP_MAX, &blen);
	else
		ret = refs_wrp_build_lx_link((const u8 *)op->dst, len, buf,
					     REFS_WRP_MAX, &blen);
	if (!ret) {
		do {
			ws_ctx(s, &c, NULL);
			ret = refs_wns_create_rp(s->w.tx, &c, p.pdir, p.n16,
						 p.units, s->now, buf, blen,
						 &nw);
		} while (ws_again(s, ret));
		ret = ws_post(s, ret, 0);
	}
	free(buf);
	return ret == -E2BIG ? -ENAMETOOLONG : ret;
}

/*
 * A FIFO or a socket as the kernel's refs_kns_mknod() writes it (spec 051
 * FR-013): LX_FIFO or AF_UNIX without data through refs_wns_create_rp()
 */
static int op_mkspecial(struct ws *s, const struct ws_path *p, u32 tag)
{
	u8 buf[REFS_WRP_AF_UNIX_LEN];
	struct refs_wns_new nw = {};
	struct refs_wns_ctx c;
	u32 blen = 0;
	int ret = refs_wrp_build_special(tag, buf, sizeof(buf), &blen);

	if (!ret)
		ret = ws_space(s, 0);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_create_rp(s->w.tx, &c, p->pdir, p->n16,
					 p->units, s->now, buf, blen, &nw);
	} while (ws_again(s, ret));
	ret = ws_post(s, ret, 0);
	return ret == -E2BIG ? -ENOSPC : ret;
}

/*
 * A device node through refs_wns_create_dev() (WS_MKDEV): the mode,
 * numbers and owner of @op; a FIFO or a socket of the mode through
 * op_mkspecial()
 */
static int op_mkdev(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_wns_new nw = {};
	struct refs_wns_dev d = {
		.mode = (u32)op->a, .major = (u32)(op->b >> 32),
		.minor = (u32)op->b, .uid = (u32)op->c,
		.gid = (u32)(op->c >> 32),
	};
	struct refs_wns_ctx c;
	struct refs_entry e;
	struct ws_path p;
	int ret;

	switch (op->a & 0170000) {
	case 0020000:
		d.tag = REFS_TAG_LX_CHR;
		break;
	case 0060000:
		d.tag = REFS_TAG_LX_BLK;
		break;
	case 0010000:
		d.tag = REFS_TAG_LX_FIFO;
		break;
	case 0140000:
		d.tag = REFS_TAG_AF_UNIX;
		break;
	default:
		return -EINVAL;
	}
	ret = ws_parent(s, op->path, &p);
	if (!ret && p.root)
		ret = -EEXIST;
	if (!ret)
		ret = ws_find(s, &p, &e, stored);
	if (!ret)
		return -EEXIST;
	if (ret != -ENOENT)
		return ret;
	if (d.tag == REFS_TAG_LX_FIFO || d.tag == REFS_TAG_AF_UNIX)
		return op_mkspecial(s, &p, d.tag);
	ret = ws_space(s, 0);
	if (ret)
		return ret;
	do {
		ws_ctx(s, &c, NULL);
		ret = refs_wns_create_dev(s->w.tx, &c, p.pdir, p.n16, p.units,
					  s->now, &d, &nw);
	} while (ws_again(s, ret));
	return ws_post(s, ret, 0);
}

/* symlink(2), mknod(2) of a device: the name checked, then refused (2.4) */
static int op_special(struct ws *s, const struct ws_op *op)
{
	u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	struct ws_path p;
	int ret = ws_parent(s, op->path, &p);

	if (!ret && p.root)
		ret = -EEXIST;
	if (!ret)
		ret = ws_find(s, &p, &e, stored);
	if (!ret)
		return -EEXIST;
	return ret == -ENOENT ? -EOPNOTSUPP : ret;
}

/**
 * ws_do() - run one operation of a step
 * @s: the executor
 * @op: the operation
 *
 * Return: 0, or the negative errno the operation ends with.
 */
int ws_do(struct ws *s, const struct ws_op *op)
{
	bool commit = op->kind == WS_FSYNC || op->kind == WS_SYNC ||
		      op->kind == WS_COMMIT;
	int ret = 0;

	s->now = WS_CLOCK_BASE + (u64)(s->index + 1) * WS_TICK;
	s->in_op = true;
	if (op->kind == WS_CLOSE) {
		if (op->via < 0 || op->via >= WS_MAXH || !s->h[op->via].used)
			ret = -EBADF;
		else
			ret = ws_release(s, &s->h[op->via]);
		goto out;
	}
	if (op->kind == WS_UNSUPPORTED) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	/* a poisoned session: changes -EROFS, commits -EIO (038 FR-006) */
	if (s->w.poisoned || s->w.closed) {
		ret = commit ? -EIO : -EROFS;
		goto out;
	}
	switch (op->kind) {
	case WS_MKDIR:
		ret = op_mkdir(s, op);
		break;
	case WS_CREATE:
		ret = op_create(s, op);
		break;
	case WS_OVERWRITE:
	case WS_WRITE:
	case WS_APPEND:
		ret = op_write(s, op);
		break;
	case WS_TRUNC:
	case WS_FALLOC:
		ret = op_size(s, op);
		break;
	case WS_PUNCH:
		ret = op_punch(s, op);
		break;
	case WS_INTEG:
	case WS_SPFLAG:
		ret = op_integ(s, op);
		break;
	case WS_RENAME:
		ret = op_rename(s, op);
		break;
	case WS_LINK:
		ret = op_link(s, op);
		break;
	case WS_SPARSE:
		ret = op_sparse(s, op);
		break;
	case WS_SETATTR:
	case WS_ATTRIB:
		ret = op_attr(s, op);
		break;
	case WS_SETTIME:
		ret = op_settime(s, op);
		break;
	case WS_DELETE:
		ret = op_remove(s, op->path, false);
		break;
	case WS_RMDIR:
		ret = op_remove(s, op->path, true);
		break;
	case WS_FSYNC: {
		u8 stored[2 * REFS_NS_NAME_MAX];
		struct refs_entry e;
		struct ws_path p;

		ret = ws_get(s, op->path, &p, &e, stored);
		if (!ret)
			ret = ws_commit(s) ? -EIO : 0;
		break;
	}
	case WS_SYNC:
	case WS_COMMIT:
		ret = ws_commit(s) ? -EIO : 0;
		break;
	case WS_XSET:
	case WS_XDEL:
		ret = op_xattr(s, op);
		break;
	case WS_EASET:
	case WS_EADEL:
		ret = op_ea(s, op);
		break;
	case WS_HOLD:
		ret = op_hold(s, op);
		break;
	case WS_RPSET:
	case WS_RPDEL:
		ret = op_rp(s, op);
		break;
	case WS_SLINK:
		ret = op_slink(s, op);
		break;
	case WS_MKDEV:
		ret = op_mkdev(s, op);
		break;
	case WS_SYMLINK:
	case WS_MKNOD:
		ret = op_special(s, op);
		break;
	default:
		ret = -EINVAL;
	}
out:
	/* a commit before a retry failed (wr_post): an I/O error to the caller */
	if (ret == -EAGAIN)
		ret = -EIO;
	s->in_op = false;
	s->index++;
	return ret;
}

/**
 * ws_q119_mode() - the Q-119 test mode of REFS_TEST_Q119
 * @env: the variable's value, or NULL when it is not set
 * @mode: gets the mode
 *
 * Return: 0 ("newlog", or not set: off); -EINVAL for any other value.
 */
int ws_q119_mode(const char *env, enum ws_q119 *mode)
{
	*mode = WS_Q119_OFF;
	if (!env)
		return 0;
	if (strcmp(env, "newlog"))
		return -EINVAL;
	*mode = WS_Q119_NEWLOG;
	return 0;
}

/* WS_Q119_NEWLOG: the first commit's control block slot (F-WR-126 "Order") */
static int q119_ctl(void *ctx, u64 lsn)
{
	struct ws *s = ctx;
	int ret;

	if (s->q119_done)
		return 0;
	ret = refs_upg_log_write(&s->rec->dev, &s->w.vol->vbr, &s->q119_lg);
	if (!ret)
		s->q119_done = true;
	return ret;
}

/*
 * The Q-119 mode starts only on what it was made for: 3.14 with both log
 * control records in the 0x38 form (Windows 11's, F-LOG-004)
 */
static int q119_setup(struct ws *s, struct refs_volume *vol, char *msg,
		      size_t len)
{
	struct refs_upg_step st = {
		.to = 14,
		.log = REFS_UPG_LOG_NEW,
		.log_gen_one = true,
	};
	int ret;

	if (vol->vbr.minor != 14 ||
	    refs_wgate_log_poff(vol) != REFS_MLOG_POFF_34) {
		snprintf(msg, len,
			 "REFS_TEST_Q119: not a 3.14 volume with its log in the 0x38 form");
		return -EROFS;
	}
	ret = refs_upg_log_plan(&s->rec->dev, vol, &st, NULL, &s->q119_lg, msg,
				len);
	if (ret)
		return ret;
	s->w.test_ctl = q119_ctl;
	s->w.test_ctl_ctx = s;
	s->w.test_log_pos = s->q119_lg.new_pos;
	return 0;
}

/**
 * ws_start() - the writer session on an overlay of @base
 * @s: zeroed state; @s->on_commit and @s->ctx may be set
 * @base: the seed device (read-only; borrowed)
 * @data_bound: file data that commits early (0: the session's default)
 * @msg: the refusal of the write gates
 * @len: room in @msg
 *
 * Return: 0, or the refusal of the gates or of the session start.
 */
int ws_start(struct ws *s, struct refs_dev *base, u64 data_bound, char *msg,
	     size_t len)
{
	struct refs_open_opts oo = { 0 };
	struct refs_volume *vol = NULL;
	struct refs_ns *ns = NULL;
	int ret;

	if (!s->content)
		s->content = ws_lab_bytes;
	s->buf = malloc(WS_CHUNK);
	if (!s->buf)
		return -ENOMEM;
	ret = ws_ov_create(base, &s->ov);
	if (!ret)
		ret = refs_wdev_create(s->ov, &s->rec);
	if (!ret)
		ret = refs_volume_open(&s->rec->dev, NULL, &vol);
	if (!ret)
		ret = refs_ns_open(vol, &ns);
	if (!ret)
		ret = refs_wgate_mount(vol, REFS_WGATE_RW, msg, len);
	if (!ret && s->q119)
		ret = q119_setup(s, vol, msg, len);
	if (ret) {
		if (ns)
			refs_ns_close(ns);
		if (vol)
			refs_volume_close(vol);
		return ret;
	}
	ret = refs_wsess_start(&s->w, &s->rec->dev, &oo, vol, ns,
			       REFS_WSESS_COMMIT_DEFAULT);
	s->started = true;	/* the session owns vol and ns now */
	if (!ret && data_bound)
		s->w.data_bound = data_bound;
	return ret;
}

/**
 * ws_finish() - the last closes, then the clean unmount
 * @s: the executor
 *
 * Return: refs_wsess_close()'s result.
 */
int ws_finish(struct ws *s)
{
	u32 i;

	for (i = 0; i < WS_MAXH; i++)
		if (s->h[i].used)
			ws_release(s, &s->h[i]);
	/* the last batch commits on its own first: its check runs */
	if (!s->w.poisoned && !s->w.closed)
		ws_commit(s);
	return refs_wsess_close(&s->w);
}

void ws_free(struct ws *s)
{
	if (s->started)
		refs_wsess_free(&s->w);
	if (s->rec)
		refs_wdev_free(s->rec);
	if (s->ov)
		refs_dev_put(s->ov);
	free(s->buf);
	memset(s, 0, sizeof(*s));
}

/* ---------- FR-013: the open transaction's dirty set ---------- */

static u64 fp_mix(u64 h, const void *p, size_t len)
{
	const u8 *b = p;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= b[i];
		h *= 0x100000001B3ULL;
	}
	return h;
}

/**
 * ws_fingerprint() - a hash of everything a change would leave behind
 * @s: the executor
 *
 * The transaction's roots, changed tables, counts and every dirty page's
 * rows (030), the pending deletes and the queued journal records: a
 * refused operation must leave it as it was (FR-013).
 *
 * Return: the hash.
 */
u64 ws_fingerprint(const struct ws *s)
{
	const struct refs_wtx *tx = s->w.tx;
	u64 h = 0xCBF29CE484222325ULL;
	u32 i, j;

	if (!tx)
		return 0;
	h = fp_mix(h, tx->roots, sizeof(tx->roots));
	h = fp_mix(h, &tx->changed, sizeof(tx->changed));
	h = fp_mix(h, &tx->ndirty, sizeof(tx->ndirty));
	h = fp_mix(h, &tx->nfreed, sizeof(tx->nfreed));
	h = fp_mix(h, &tx->state, sizeof(tx->state));
	for (i = 0; i < tx->nfreed; i++) {
		h = fp_mix(h, &tx->freed[i].lcn, sizeof(tx->freed[i].lcn));
		h = fp_mix(h, &tx->freed[i].n, sizeof(tx->freed[i].n));
	}
	for (i = 0; i < tx->ndirty; i++) {
		const struct refs_wnode *n = (const struct refs_wnode *)tx->dirty[i];

		h = fp_mix(h, &n->nrows, sizeof(n->nrows));
		h = fp_mix(h, &n->table_id, sizeof(n->table_id));
		for (j = 0; j < n->nrows; j++) {
			h = fp_mix(h, n->rows[j].key, n->rows[j].key_len);
			h = fp_mix(h, n->rows[j].val, n->rows[j].val_len);
		}
	}
	h = fp_mix(h, &s->w.pend.count, sizeof(s->w.pend.count));
	h = fp_mix(h, &s->w.changed, sizeof(s->w.changed));
	if (s->w.usn)
		h = fp_mix(h, &s->w.usn->queued, sizeof(s->w.usn->queued));
	return h;
}

/* ---------- the checks of an image ---------- */

struct ls_ent {
	char *path;
	bool dir;
	u64 size;
	char sha[65];
	struct refs_file_id id;
	u32 attr;
	struct refs_times t;
	char *streams;		/* JSON array text */
	bool other;		/* a reparse point (scan.py's "other") */
	u32 names;		/* names of the same file in the listing */
	int group;
};

struct ls {
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct ws_check *c;
	struct ls_ent *e;
	size_t n;
	size_t cap;
	u8 *buf;
	bool want;
};

static void ls_err(struct ls *l, const char *path, const char *what, int err)
{
	l->c->read_errors++;
	if (!l->c->first[0])
		snprintf(l->c->first, sizeof(l->c->first),
			 "reader: %.160s: %s (%d)", path[0] ? path : "/", what,
			 err);
}

/* SHA-256 of @len zero bytes into @c, which nothing went into yet */
static void ls_zeros(struct refs_sha256 *c, u64 len)
{
	static const u8 zero[1U << 16];

	while (len) {
		u32 n = len < sizeof(zero) ? (u32)len : sizeof(zero);

		refs_sha256_update(c, zero, n);
		len -= n;
	}
}

/*
 * The digest of a stream. All of it is read each time; that of one with
 * nothing but zeros is worked out once for each size (the filler files of a
 * nearly full seed are listed after every commit)
 */
static int ls_read(struct ls *l, struct refs_stream *st, u64 *size, char *hex)
{
	static struct {
		u64 size;
		char hex[65];
	} known[16];
	static u32 next;
	struct refs_stream_info si;
	struct refs_sha256 c;
	u8 dig[32];
	u64 off = 0;
	bool zeros = true;
	int ret = 0;
	u32 i;

	refs_stream_stat(st, &si);
	refs_sha256_init(&c);
	while (off < si.size) {
		u32 n = si.size - off < (1U << 20) ? (u32)(si.size - off) :
			1U << 20, done = 0;

		ret = refs_stream_read(st, off, l->buf, n, &done);
		if (!ret && done != n)
			ret = -EIO;
		if (ret)
			break;
		if (zeros && (l->buf[0] || memcmp(l->buf, l->buf + 1, n - 1))) {
			ls_zeros(&c, off);
			zeros = false;
		}
		if (!zeros)
			refs_sha256_update(&c, l->buf, n);
		off += n;
	}
	*size = si.size;
	l->c->bytes += off;
	for (i = 0; zeros && !ret && i < ARRAY_SIZE(known); i++) {
		if (known[i].hex[0] && known[i].size == off) {
			memcpy(hex, known[i].hex, sizeof(known[i].hex));
			return 0;
		}
	}
	if (zeros)
		ls_zeros(&c, off);
	refs_sha256_final(&c, dig);
	refs_sha256_hex(dig, hex);
	if (zeros && !ret) {
		known[next].size = off;
		memcpy(known[next].hex, hex, sizeof(known[next].hex));
		next = (next + 1) % ARRAY_SIZE(known);
	}
	return ret;
}

static void json_str(FILE *f, const char *s)
{
	fputc('"', f);
	for (; *s; s++) {
		unsigned char ch = (unsigned char)*s;

		if (ch == '"' || ch == '\\')
			fprintf(f, "\\%c", ch);
		else if (ch < 0x20)
			fprintf(f, "\\u%04x", ch);
		else
			fputc(ch, f);
	}
	fputc('"', f);
}

struct ls_snames {
	struct ls *l;
	const struct refs_entry *e;
	const char *path;
	char *out;
	size_t len;
	size_t cap;
	bool first;
};

static int ls_append(struct ls_snames *x, const char *text)
{
	size_t n = strlen(text);

	if (x->len + n + 1 > x->cap) {
		size_t cap = (x->cap + n + 1) * 2;
		char *p = realloc(x->out, cap);

		if (!p)
			return -ENOMEM;
		x->out = p;
		x->cap = cap;
	}
	memcpy(x->out + x->len, text, n + 1);
	x->len += n;
	return 0;
}

static int ls_stream(void *ctx, const struct refs_stream_ent *se)
{
	struct ls_snames *x = ctx;
	char name[1024], hex[65], buf[1200], line[2048];
	struct refs_stream *st;
	u64 size = 0;
	size_t i, o = 0;
	int ret;

	if (se->snapshot)
		return 0;
	refs_utf16_to_display(se->name, se->name_len, name, sizeof(name));
	ret = refs_stream_open(x->l->ns, x->e, REFS_S_NAMED, se->name,
			       se->name_len, &st);
	if (!ret) {
		ret = ls_read(x->l, st, &size, hex);
		refs_stream_close(st);
	}
	if (ret) {
		ls_err(x->l, x->path, "a named stream cannot be read", ret);
		return 0;
	}
	/* the name as JSON (display names have no quote or control byte) */
	for (i = 0; name[i] && o < sizeof(buf) - 200; i++) {
		if (name[i] == '"' || name[i] == '\\')
			buf[o++] = '\\';
		buf[o++] = name[i];
	}
	buf[o] = 0;
	snprintf(line, sizeof(line),
		 "%s{\"name\":\"%s\",\"type\":\"$DATA\",\"size\":%llu,%s",
		 x->first ? "" : ",", buf, (unsigned long long)size,
		 "\"sha256\":\"");
	strcat(line, hex);
	strcat(line, "\"}");
	x->first = false;
	return ls_append(x, line);
}

static int ls_add(struct ls *l, struct ls_ent **out)
{
	if (l->n == l->cap) {
		size_t cap = l->cap ? l->cap * 2 : 256;
		struct ls_ent *p = realloc(l->e, cap * sizeof(*p));

		if (!p)
			return -ENOMEM;
		l->e = p;
		l->cap = cap;
	}
	*out = &l->e[l->n++];
	memset(*out, 0, sizeof(**out));
	return 0;
}

struct ls_kids {
	struct refs_entry *e;
	u8 **names;
	size_t n;
	size_t cap;
};

static int ls_kid(void *ctx, const struct refs_entry *e)
{
	struct ls_kids *k = ctx;

	if (k->n == k->cap) {
		size_t cap = k->cap ? k->cap * 2 : 32;
		struct refs_entry *p = realloc(k->e, cap * sizeof(*p));
		u8 **q;

		if (!p)
			return -ENOMEM;
		k->e = p;
		q = realloc(k->names, cap * sizeof(*q));
		if (!q)
			return -ENOMEM;
		k->names = q;
		k->cap = cap;
	}
	k->e[k->n] = *e;
	k->names[k->n] = malloc(e->name_len ? 2U * e->name_len : 1);
	if (!k->names[k->n])
		return -ENOMEM;
	memcpy(k->names[k->n], e->name, 2U * e->name_len);
	k->e[k->n].name = k->names[k->n];
	k->n++;
	return 0;
}

static void ls_dir(struct ls *l, const char *path, u64 dir, int depth)
{
	struct ls_kids k = {};
	size_t i;
	int ret;

	if (depth > 64) {
		ls_err(l, path, "too deep", -ELOOP);
		return;
	}
	ret = refs_ns_list(l->ns, dir, REFS_NS_INFO, ls_kid, &k);
	if (ret)
		ls_err(l, path, "the folder cannot be listed", ret);
	for (i = 0; i < k.n; i++) {
		const struct refs_entry *e = &k.e[i];
		char name[1024], cpath[4096];
		struct refs_stream *st;
		struct ls_ent *x;

		refs_utf16_to_display(e->name, e->name_len, name, sizeof(name));
		snprintf(cpath, sizeof(cpath), "%s%s%s", path, path[0] ? "/" : "",
			 name);
		if (e->rec_err) {
			ls_err(l, cpath, "the record cannot be read", e->rec_err);
			continue;
		}
		if (ls_add(l, &x)) {
			ls_err(l, cpath, "out of memory", -ENOMEM);
			break;
		}
		x->path = strdup(cpath);
		x->other = e->rec.reparse_tag || e->ref_reparse_tag;
		x->dir = e->is_dir && !x->other;
		if (x->other)
			continue;
		x->attr = e->rec.attributes;
		x->t = e->rec.t;
		refs_entry_id(e, &x->id);
		if (l->want) {
			struct ls_snames sx = { l, e, cpath, NULL, 0, 0, true };

			ls_append(&sx, "[");
			ret = refs_stream_list(l->ns, e, ls_stream, &sx);
			if (ret)
				ls_err(l, cpath, "the named streams cannot be listed",
				       ret);
			ls_append(&sx, "]");
			x->streams = sx.out;
		}
		if (e->is_dir) {
			ls_dir(l, cpath, e->dir_id, depth + 1);
			continue;
		}
		/* a file's data, read whole (each name: the reader's walk) */
		l->c->files++;
		ret = refs_stream_open(l->ns, e, REFS_S_DATA, NULL, 0, &st);
		if (!ret) {
			ret = ls_read(l, st, &x->size, x->sha);
			refs_stream_close(st);
		}
		if (ret)
			ls_err(l, cpath, "the data cannot be read", ret);
	}
	for (i = 0; i < k.n; i++)
		free(k.names[i]);
	free(k.names);
	free(k.e);
}

static int ls_cmp(const void *a, const void *b)
{
	return strcmp(((const struct ls_ent *)a)->path,
		      ((const struct ls_ent *)b)->path);
}

static bool same_id(const struct refs_file_id *a, const struct refs_file_id *b)
{
	return a->dir == b->dir && a->number == b->number &&
	       a->moved == b->moved;
}

/* The listing as tests/lab/w20/scan.py writes it, plus dos and times */
static void ls_print(struct ls *l, FILE *f)
{
	size_t i, j;
	int groups = 0;

	if (l->n)
		qsort(l->e, l->n, sizeof(*l->e), ls_cmp);
	for (i = 0; i < l->n; i++) {
		struct ls_ent *a = &l->e[i];

		if (a->dir || a->other || a->names)
			continue;
		a->names = 1;
		for (j = i + 1; j < l->n; j++)
			if (!l->e[j].dir && !l->e[j].other &&
			    same_id(&a->id, &l->e[j].id))
				a->names++;
		if (a->names > 1)
			a->group = ++groups;
		for (j = i + 1; j < l->n; j++)
			if (!l->e[j].dir && !l->e[j].other &&
			    same_id(&a->id, &l->e[j].id)) {
				l->e[j].names = a->names;
				l->e[j].group = a->group;
			}
	}
	fputs("{\"schema\":1,\"generator\":\"refs-wstep\",", f);
	fputs("\"content\":\"linux-refs-lab-v1\",\"entries\":[", f);
	for (i = 0; i < l->n; i++) {
		const struct ls_ent *a = &l->e[i];
		char attrs[64] = "";

		if (!a->dir && !a->other && (a->attr & 0x1))
			strcat(attrs, "\"readonly\"");
		fputs(i ? ",{\"path\":" : "{\"path\":", f);
		json_str(f, a->path);
		if (a->other)
			fprintf(f, ",\"type\":\"other\",\"size\":0,\"sha256\":null");
		else if (a->dir)
			fprintf(f, ",\"type\":\"dir\",\"size\":0,\"sha256\":null");
		else
			fprintf(f, ",\"type\":\"file\",\"size\":%llu,\"sha256\":\"%s\"",
				(unsigned long long)a->size, a->sha);
		fprintf(f, ",\"streams\":%s,\"attributes\":[%s],\"link_count\":%u,",
			a->streams ? a->streams : "[]", attrs,
			a->dir || a->other ? 1 : a->names);
		if (a->group)
			fprintf(f, "\"hardlink_group\":\"g%d\"", a->group);
		else
			fputs("\"hardlink_group\":null", f);
		fprintf(f, ",\"dos\":%u,\"times\":{\"creation\":%llu,",
			a->attr, (unsigned long long)a->t.creation);
		fprintf(f, "\"write\":%llu,\"change\":%llu,\"access\":%llu}}",
			(unsigned long long)a->t.write,
			(unsigned long long)a->t.change,
			(unsigned long long)a->t.access);
	}
	fputs("]}", f);
}

static void ls_free(struct ls *l)
{
	size_t i;

	for (i = 0; i < l->n; i++) {
		free(l->e[i].path);
		free(l->e[i].streams);
	}
	free(l->e);
	free(l->buf);
}

/**
 * ws_check_dev() - the checks of one image (spec 044 FR-010 to FR-012)
 * @dev: the image (read only)
 * @manifest: the listing goes here as JSON (scan.py's form, NULL: none)
 * @strict: run the strict checker (029 A)
 * @c: the result
 *
 * The strict checker, then our reader on every folder, every file's data
 * and every named stream, each read whole.
 *
 * Return: 0, or the error that kept the volume from opening.
 */
int ws_check_dev(struct refs_dev *dev, FILE *manifest, bool strict,
		 struct ws_check *c)
{
	struct ls l = { .c = c, .want = !!manifest };
	struct refs_strict_report r = {};
	u32 i;
	int ret;

	memset(c, 0, sizeof(*c));
	ret = refs_volume_open(dev, NULL, &l.vol);
	if (ret) {
		snprintf(c->first, sizeof(c->first),
			 "the volume does not open (%d)", ret);
		return ret;
	}
	c->opened = true;
	if (strict && refs_strict_supported(l.vol) &&
	    !refs_strict_run(l.vol, &r)) {
		c->strict_run = true;
		c->errors = r.errors;
		c->warnings = r.warnings;
		c->clean = r.clean;
		for (i = 0; i < r.n; i++) {
			const struct refs_strict_finding *f = &r.f[i];

			if (f->sev == REFS_STRICT_WARN && f->fact &&
			    !strcmp(f->fact, "F-WR-038"))
				c->leaks++;
			if (f->sev == REFS_STRICT_ERR && !c->first[0])
				snprintf(c->first, sizeof(c->first),
					 "strict %s %s: %.200s", f->check,
					 f->fact ? f->fact : "-", f->text);
		}
		refs_strict_free(&r);
	}
	ret = refs_ns_open(l.vol, &l.ns);
	l.buf = malloc(1U << 20);
	if (ret || !l.buf) {
		ls_err(&l, "", "the namespace does not open", ret ? ret : -ENOMEM);
	} else {
		ls_dir(&l, "", REFS_NS_ROOT, 0);
		if (manifest) {
			ls_print(&l, manifest);
			c->listed = true;
		}
	}
	ls_free(&l);
	if (l.ns)
		refs_ns_close(l.ns);
	refs_volume_close(l.vol);
	return 0;
}

/* The check's numbers as one JSON object */
void ws_check_json(FILE *f, const struct ws_check *c)
{
	fprintf(f, "{\"opened\":%s,\"strict_run\":%s,\"errors\":%u,",
		c->opened ? "true" : "false", c->strict_run ? "true" : "false",
		c->errors);
	fprintf(f, "\"warnings\":%u,\"leaks\":%u,\"clean\":%s,",
		c->warnings, c->leaks, c->clean ? "true" : "false");
	fprintf(f, "\"read_errors\":%u,\"files\":%llu,\"bytes\":%llu,\"first\":",
		c->read_errors, (unsigned long long)c->files,
		(unsigned long long)c->bytes);
	json_str(f, c->first);
	fputc('}', f);
}

/* ---------- cuts and the write log (tests/crash/replay.py) ---------- */

struct sm64 {
	u64 state;
};

static u64 sm_next(struct sm64 *g)
{
	u64 z;

	g->state += 0x9E3779B97F4A7C15ULL;
	z = g->state;
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
	return z ^ (z >> 31);
}

/**
 * ws_points() - replay.py's choose_points(): @count cuts in 0..events
 * @rec: the record
 * @count: how many
 * @seed: their seed
 * @out: room for min(@count, events + 1) cuts, ascending
 *
 * Return: how many were written.
 */
u32 ws_points(const struct refs_wdev *rec, u32 count, u64 seed, u32 *out)
{
	u32 total = rec->nev + 1, n = 0, npool = 0, i, k;
	struct sm64 g = { seed ^ 0x5DEECE66DULL };
	u8 *chosen, *inpool;
	u32 *pool;

	if (count >= total) {
		for (i = 0; i < total; i++)
			out[i] = i;
		return total;
	}
	chosen = calloc(total, 1);
	inpool = calloc(total + 1, 1);
	pool = calloc(2 * (size_t)total, sizeof(*pool));
	if (!chosen || !inpool || !pool) {
		free(chosen);
		free(inpool);
		free(pool);
		return 0;
	}
	chosen[total - 1] = 1;
	n = 1;
	for (i = 0; i < rec->nev; i++)
		if (rec->ev[i].kind == REFS_WEV_FLUSH) {
			inpool[i] = 1;
			inpool[i + 1] = 1;
		}
	for (i = 0; i < total; i++)	/* sorted, without the whole log */
		if (inpool[i] && i != total - 1)
			pool[npool++] = i;
	for (i = 0; i < count / 2 && i < npool; i++) {
		u32 j = i + (u32)(sm_next(&g) % (npool - i)), t = pool[i];

		pool[i] = pool[j];
		pool[j] = t;
		if (!chosen[pool[i]]) {
			chosen[pool[i]] = 1;
			n++;
		}
	}
	while (n < count) {
		k = (u32)(sm_next(&g) % total);
		if (!chosen[k]) {
			chosen[k] = 1;
			n++;
		}
	}
	for (i = 0, k = 0; i < total; i++)
		if (chosen[i])
			out[k++] = i;
	free(chosen);
	free(inpool);
	free(pool);
	return k;
}

struct cut_w {
	u64 off;
	u64 keep;
	u32 ev;
};

/**
 * ws_cut() - replay.py's plan_cut() and apply_cut() into a new overlay
 * @rec: the record of the run
 * @base: the seed
 * @n: the cut: the first @n events
 * @seed: the run's cut seed
 * @loss: WS_LOSS_NONE, _DROP or _TEAR
 * @sector: where a torn write may end (0: 512)
 * @out: the image after the cut, an overlay of @base
 *
 * Return: 0, -ERANGE, -ENOMEM.
 */
int ws_cut(const struct refs_wdev *rec, struct refs_dev *base, u32 n, u64 seed,
	   int loss, u32 sector, struct refs_dev **out)
{
	struct cut_w *plan;
	u32 last = 0, i, np = 0, nd;
	struct sm64 g;
	int ret = 0;

	if (n > rec->nev)
		return -ERANGE;
	if (!sector)
		sector = 512;
	for (i = 0; i < n; i++)
		if (rec->ev[i].kind == REFS_WEV_FLUSH)
			last = i + 1;
	plan = calloc(n ? n : 1, sizeof(*plan));
	if (!plan)
		return -ENOMEM;
	/* the durable writes first, in order */
	for (i = 0; i < n; i++)
		if (rec->ev[i].kind == REFS_WEV_WRITE && i < last)
			plan[np++] = (struct cut_w){ rec->ev[i].off,
						     rec->ev[i].len, i };
	nd = np;
	g.state = seed ^ (n * 0xD1B54A32D192ED03ULL);
	g.state = sm_next(&g);		/* cut_seed() */
	for (i = last; i < n; i++) {
		const struct refs_wev *e = &rec->ev[i];
		u64 u, keep = e->len;

		if (e->kind != REFS_WEV_WRITE)
			continue;
		if (loss == WS_LOSS_NONE) {
			plan[np++] = (struct cut_w){ e->off, keep, i };
			continue;
		}
		u = sm_next(&g);
		if ((u & 3) == 0)
			continue;
		if (loss == WS_LOSS_TEAR && (u & 3) == 1) {
			u64 first = (e->off / sector + 1) * sector, ncuts;

			if (first < e->off + e->len) {
				ncuts = (e->off + e->len - 1 - first) / sector + 1;
				keep = first + ((u >> 8) % ncuts) * sector - e->off;
			}
		}
		plan[np++] = (struct cut_w){ e->off, keep, i };
	}
	if (loss == WS_LOSS_TEAR)
		for (i = np - nd; i > 1; i--) {
			u32 j = (u32)(sm_next(&g) % i);
			struct cut_w t = plan[nd + i - 1];

			plan[nd + i - 1] = plan[nd + j];
			plan[nd + j] = t;
		}
	ret = ws_ov_create(base, out);
	for (i = 0; !ret && i < np; i++)
		ret = refs_dev_write(*out, plan[i].off,
				     refs_wdev_data(rec, &rec->ev[plan[i].ev]),
				     plan[i].keep);
	free(plan);
	if (ret && *out) {
		refs_dev_put(*out);
		*out = NULL;
	}
	return ret;
}

static u32 crc_tab[256];

static u32 crc32_ieee(u32 crc, const void *buf, size_t len)
{
	const u8 *p = buf;
	size_t i;

	if (!crc_tab[1]) {
		u32 k, c, b;

		for (k = 0; k < 256; k++) {
			c = k;
			for (b = 0; b < 8; b++)
				c = c & 1 ? 0xEDB88320U ^ (c >> 1) : c >> 1;
			crc_tab[k] = c;
		}
	}
	crc = ~crc;
	for (i = 0; i < len; i++)
		crc = crc_tab[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
	return ~crc;
}

static void put32(u8 *p, u32 v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

static void put64(u8 *p, u64 v)
{
	put32(p, (u32)v);
	put32(p + 4, (u32)(v >> 32));
}

/**
 * ws_log_emit() - the record as a write log (029 F, tests/crash/README.md)
 * @rec: the record
 * @size: the image size for the header
 * @sector: the sector size for the header
 * @sink: takes the bytes in order
 * @ctx: for @sink
 *
 * Event i gets the time i (the executor's ops.json counts events, so
 * opstate.py ties operations to cuts as with real times).
 *
 * Return: 0 or @sink's error.
 */
int ws_log_emit(const struct refs_wdev *rec, u64 size, u32 sector,
		ws_sink_fn sink, void *ctx)
{
	u8 h[32] = "RFSWLOG";
	u32 i;
	int ret;

	put32(h + 8, 1);
	put32(h + 12, sector);
	put64(h + 16, size);
	put64(h + 24, 0);
	ret = sink(ctx, h, sizeof(h));
	for (i = 0; !ret && i < rec->nev; i++) {
		const struct refs_wev *e = &rec->ev[i];
		bool w = e->kind == REFS_WEV_WRITE;
		const u8 *data = w ? refs_wdev_data(rec, e) : NULL;
		u32 len = w ? (u32)e->len : 0;
		u8 r[32] = {};

		r[0] = w ? 1 : 2;
		put32(r + 4, len);
		put64(r + 8, w ? e->off : 0);
		put64(r + 16, i);
		put32(r + 24, i);
		put32(r + 28, crc32_ieee(crc32_ieee(0, r, 28), data, len));
		ret = sink(ctx, r, sizeof(r));
		if (!ret && len)
			ret = sink(ctx, data, len);
	}
	return ret;
}
