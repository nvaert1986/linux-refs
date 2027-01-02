// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_strict_v1x_test.c - KUnit-style tests of the strict checker on ReFS
 * 1.1 and 1.2 (spec 057 T006, SC-003): one planted fault per rule on a copy
 * of a volume without findings. Each fault must be found and named (check,
 * fact, severity, words of the text), and nothing else may be reported but
 * the consequences listed with it. Userspace only.
 *
 * A fault is made on an overlay, so the volume below is never written. The
 * places are found by walking the trees (object, row, attribute), not by
 * fixed offsets, and an edit gets new checksums up to both checkpoints: what
 * the checker sees is a volume whose checksums are all right. The walker here
 * is written for the tests and shares nothing with the checker.
 *
 * The volumes: the builder's of 1.1 and 1.2 (invented content), and with
 * REFS_STRICT_V1X_IMAGES="FILE@OFFSET:..." in the environment also copies
 * of Windows-made ones, where a fault without a place on that volume is
 * counted, not failed. REFS_STRICT_V1X_FLIPS=N sets the number of random
 * changes per volume (for a sanitizer build).
 *
 * Not planted: a failed allocation; a bit of table 0x0E without a row of
 * 0x0D on the builder's volumes (one 64 MiB range: there the bit of a range
 * with a row is cleared, the same rule).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_crc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "tests/refs_build.h"
#include "tests/refs_overlay.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define REFLEN		REFS_V1X_REF_SIZE
#define SI(v)		((v) + 0x28)	/* standard information of a record */
#define CKPT_ROOTS	0x98		/* the six root references */
#define ROOT_OBJ	0
#define ROOT_0E		1
#define ROOT_0D		2
#define ROOT_0C		3
#define ROOT_SCHEMA	4
#define ROOT_PARENT	5
#define REC_ROOT2	0x320		/* a file record's second root */
#define PAGE_ROOT2	0x3698		/* an object root page's */
#define GLOBAL_ROOT2	0x3690		/* a global table's, not of an allocator */
#define ALL		"*"		/* any other finding is accepted */

#define N_A		1		/* the volume has no place for a fault */

/* ---- a volume under test ---- */

struct ed {
	struct refs_dev *ov;	/* the overlay the faults go to */
	struct refs_dev dev;	/* the same, with one block that fails */
	u64 bad;
	u64 nblocks;
	u64 sb_ck[2];		/* the checkpoint blocks */
	int newest;
	u64 clock;
	u32 flags;		/* of the boot sector */
	u8 minor;
};

static int ed_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct ed *e = dev->priv;

	if (e->bad && off < (e->bad + 1) * BS && off + len > e->bad * BS)
		return -EIO;
	return refs_dev_read(e->ov, off, buf, len);
}

static const struct refs_dev_ops ed_ops = { .read = ed_read };

static int borrow_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static void borrow_release(struct refs_dev *dev)
{
	free(dev);
}

static const struct refs_dev_ops borrow_ops = {
	.read = borrow_read,
	.release = borrow_release,
};

static void ed_close(struct ed *e)
{
	refs_dev_put(e->ov);
	e->ov = NULL;
}

/* A new overlay over @base */
static int ed_open(struct ed *e, struct refs_dev *base)
{
	struct refs_dev *b = calloc(1, sizeof(*b));
	struct refs_volume *vol;
	int ret;

	memset(e, 0, sizeof(*e));
	if (!b)
		return -ENOMEM;
	*b = (struct refs_dev){ .ops = &borrow_ops, .priv = base,
				.size = base->size };
	ret = refs_overlay_create(b, &e->ov);
	if (ret)
		return ret;
	e->dev = (struct refs_dev){ .ops = &ed_ops, .priv = e,
				    .size = base->size };
	ret = refs_volume_open(&e->dev, NULL, &vol);
	if (ret) {
		ed_close(e);
		return ret;
	}
	e->nblocks = vol->vbr.v1x_blocks;
	e->minor = vol->vbr.minor;
	e->flags = vol->vbr.flags;
	e->sb_ck[0] = vol->sb.ckpt_lcn[0];
	e->sb_ck[1] = vol->sb.ckpt_lcn[1];
	e->newest = vol->ck.lcn == e->sb_ck[1];
	e->clock = vol->ck.clock;
	refs_volume_close(vol);
	return 0;
}

static int rd(struct ed *e, u64 block, u8 *pg)
{
	return refs_dev_read(e->ov, block * BS, pg, BS);
}

static int wr(struct ed *e, u64 block, const u8 *pg)
{
	return refs_overlay_patch(e->ov, block * BS, pg, BS);
}

/* ---- a way down a tree, and the checksums back up ---- */

struct path {
	int n;
	struct {
		u64 block;
		u32 ref;	/* in this page: the reference to the next */
		u32 node;	/* the index header of the tree here */
		u8 *pg;
	} lv[10];
};

static void pop(struct path *p)
{
	free(p->lv[--p->n].pg);
}

static void path_free(struct path *p)
{
	while (p->n)
		pop(p);
}

/* The page behind the reference at @ref of the last one */
static int push(struct ed *e, struct path *p, u32 ref, u32 node)
{
	u64 block = e->sb_ck[e->newest];
	u8 *pg = malloc(BS);

	if (!pg || p->n == ARRAY_SIZE(p->lv)) {
		free(pg);
		return -ENOMEM;
	}
	if (p->n) {
		p->lv[p->n - 1].ref = ref;
		block = refs_le64(p->lv[p->n - 1].pg + ref);
	}
	p->lv[p->n].block = block;
	p->lv[p->n].node = node;
	p->lv[p->n].ref = 0;
	p->lv[p->n++].pg = pg;
	return rd(e, block, pg);
}

static u8 *top(const struct path *p)
{
	return p->lv[p->n - 1].pg;
}

/* The self checksum of a checkpoint or superblock, its reference at @ref */
static void self_seal(u8 *pg, u32 ref)
{
	u8 old[REFLEN];

	memcpy(old, pg + ref, REFLEN);
	memset(pg + ref, 0, REFLEN);
	rb_put64(old + 0x10, refs_crc64_nvme(pg, BS));
	memcpy(pg + ref, old, REFLEN);
}

/* New checksums from the last page up to both checkpoints */
static int seal(struct ed *e, struct path *p)
{
	u8 *other;
	int i, ret = 0;

	for (i = p->n - 1; i > 0 && !ret; i--) {
		ret = wr(e, p->lv[i].block, p->lv[i].pg);
		rb_put64(p->lv[i - 1].pg + p->lv[i - 1].ref + 0x10,
			 refs_crc64_nvme(p->lv[i].pg, BS));
	}
	other = malloc(BS);
	if (!other)
		ret = -ENOMEM;
	if (!ret)
		ret = rd(e, e->sb_ck[!e->newest], other);
	if (!ret) {
		memcpy(other + CKPT_ROOTS, p->lv[0].pg + CKPT_ROOTS,
		       6 * REFLEN);
		self_seal(other, 0x80);
		self_seal(p->lv[0].pg, 0x80);
		ret = wr(e, e->sb_ck[!e->newest], other);
	}
	if (!ret)
		ret = wr(e, p->lv[0].block, p->lv[0].pg);
	free(other);
	path_free(p);
	return ret;
}

/* ---- rows ---- */

struct hit {
	u8 *h;			/* the index header it was found in */
	u32 i;
	u8 *row;
	u8 *key;
	u8 *val;
	u32 klen;
	u32 vlen;
};

static u32 nrows(const u8 *h)
{
	return refs_le32(h + 0x14);
}

static u32 entry(const u8 *h, u32 i)
{
	return refs_le32(h + 0x10) + 4 * i;
}

static void row_at(u8 *h, u32 i, struct hit *t)
{
	t->h = h;
	t->i = i;
	t->row = h + refs_le32(h + entry(h, i));
	t->key = t->row + refs_le16(t->row + 4);
	t->klen = refs_le16(t->row + 6);
	t->val = t->row + refs_le16(t->row + 0x0A);
	t->vlen = refs_le32(t->row + 0x0C);
}

static void add32(u8 *p, u32 n)
{
	rb_put32(p, refs_le32(p) + n);
}

static void swap_entries(u8 *h, u32 i)
{
	u32 a = refs_le32(h + entry(h, i)), b = refs_le32(h + entry(h, i + 1));

	rb_put32(h + entry(h, i), b);
	rb_put32(h + entry(h, i + 1), a);
}

/* A row behind all others; false: no room */
static bool append(u8 *h, const u8 *key, u32 klen, const u8 *val, u32 vlen,
		   u16 flags)
{
	u32 voff = (0x10 + klen + 7) & ~7U, size = (voff + vlen + 7) & ~7U;
	u32 re = refs_le32(h + 4), ks = refs_le32(h + 0x10), n = nrows(h);
	u8 *p = h + re;

	if (ks - re < size + 4)
		return false;
	memset(p, 0, size);
	rb_put32(p, size);
	rb_put16(p + 4, 0x10);
	rb_put16(p + 6, klen);
	rb_put16(p + 8, flags);
	rb_put16(p + 0x0A, voff);
	rb_put32(p + 0x0C, vlen);
	if (klen)
		memcpy(p + 0x10, key, klen);
	memcpy(p + voff, val, vlen);
	memmove(h + ks - 4, h + ks, 4 * n);
	rb_put32(h + ks - 4 + 4 * n, re);
	rb_put32(h + 4, re + size);
	rb_put32(h + 0x10, ks - 4);
	rb_put32(h + 0x14, n + 1);
	add32(h + 8, -(size + 4));
	return true;
}

/*
 * A row of a second root, at the place of its key: the first 16 bytes of
 * the value, stored once (F-V1X-051)
 */
static bool insert(u8 *h, const u8 *val, u32 vlen)
{
	u32 re = refs_le32(h + 4), ks = refs_le32(h + 0x10), i = nrows(h);
	u32 size = 0x10 + vlen;
	struct hit a, b;
	u8 *p = h + re;

	if (ks - re < size + 4)
		return false;
	memset(p, 0, 0x10);
	rb_put32(p, size);
	rb_put16(p + 4, 0x10);
	rb_put16(p + 6, 16);
	rb_put16(p + 0x0A, 0x10);
	rb_put32(p + 0x0C, vlen);
	memcpy(p + 0x10, val, vlen);
	memmove(h + ks - 4, h + ks, 4 * i);
	rb_put32(h + ks - 4 + 4 * i, re);
	rb_put32(h + 4, re + size);
	rb_put32(h + 0x10, ks - 4);
	rb_put32(h + 0x14, i + 1);
	add32(h + 8, -(size + 4));
	for (; i; i--) {
		row_at(h, i - 1, &a);
		row_at(h, i, &b);
		if (refs_le64(a.key) < refs_le64(b.key))
			break;
		swap_entries(h, i - 1);
	}
	return true;
}

/* The row @t as it is, behind all others of @h */
static bool copy_row(u8 *h, const struct hit *t)
{
	u32 re = refs_le32(h + 4), ks = refs_le32(h + 0x10), n = nrows(h);
	u32 size = refs_le32(t->row);

	if (ks - re < size + 4)
		return false;
	memcpy(h + re, t->row, size);
	memmove(h + ks - 4, h + ks, 4 * n);
	rb_put32(h + ks - 4 + 4 * n, re);
	rb_put32(h + 4, re + size);
	rb_put32(h + 0x10, ks - 4);
	rb_put32(h + 0x14, n + 1);
	add32(h + 8, -(size + 4));
	return true;
}

/* A node without rows, its key index to end where it did; @level 0 or 1 */
static void empty_node(u8 *h, u32 end, u8 level)
{
	rb_put32(h, 0x20);
	rb_put32(h + 4, 0x20);
	rb_put32(h + 8, end - 0x20);
	rb_put32(h + 0x10, end);
	rb_put32(h + 0x14, 0);
	rb_put32(h + 0x18, end);
	h[0x0C] = level;
	h[0x0D] = (h[0x0D] & ~1) | level;
}

/* A page below @above: its header but for the block, and a node without rows */
static void new_page(u8 *pg, const u8 *above, u64 block, u8 level)
{
	memset(pg, 0, BS);
	memcpy(pg, above, 0x30);
	rb_put64(pg, block);
	rb_put32(pg + 0x30, 8);
	empty_node(pg + 0x38, BS - 0x38, level);
}

/* The reference @ref, to the page @pg */
static void refer(u8 *ref, const u8 *pg)
{
	memcpy(ref, pg, 8);
	rb_put64(ref + 0x10, refs_crc64_nvme(pg, BS));
}

typedef bool (*match_t)(struct ed *e, const struct hit *t, u64 arg);

/* The first leaf row @match takes, @p left at its page: 0, N_A or an error */
static int tree_find(struct ed *e, struct path *p, match_t match, u64 arg,
		     struct hit *t)
{
	u8 *h = top(p) + p->lv[p->n - 1].node;
	bool inner = h[0x0C];
	u32 i;
	int ret;

	for (i = 0; i < nrows(h); i++) {
		row_at(h, i, t);
		if (!inner) {
			if (match(e, t, arg))
				return 0;
			continue;
		}
		ret = push(e, p, t->val - top(p), 0x38);
		if (!ret)
			ret = tree_find(e, p, match, arg, t);
		if (ret != N_A)
			return ret;
		pop(p);
	}
	return N_A;
}

/* A global table: its root page */
static int open_global(struct ed *e, struct path *p, int root)
{
	int ret;

	memset(p, 0, sizeof(*p));
	ret = push(e, p, 0, 0);
	if (!ret)
		ret = push(e, p, CKPT_ROOTS + REFLEN * root, 0);
	if (!ret)
		p->lv[1].node = 0x30 + refs_le32(top(p) + 0x30);
	return ret;
}

static int find_global(struct ed *e, struct path *p, int root, match_t match,
		       u64 arg, struct hit *t)
{
	int ret = open_global(e, p, root);

	return ret ? ret : tree_find(e, p, match, arg, t);
}

static bool m_object(struct ed *e, const struct hit *t, u64 id)
{
	return refs_le64(t->key + 8) == id;
}

static bool m_any(struct ed *e, const struct hit *t, u64 arg)
{
	return true;
}

/* The row of object @id in the object table */
static int obj_row(struct ed *e, struct path *p, u64 id, struct hit *t)
{
	return find_global(e, p, ROOT_OBJ, m_object, id, t);
}

/* The root page of object @id */
static int open_object(struct ed *e, struct path *p, u64 id)
{
	struct hit t;
	int ret = obj_row(e, p, id, &t);

	if (!ret)
		ret = push(e, p, t.val - top(p), 0x30 + 0xE8);
	return ret;
}

/* The next object ID after @id of a directory of users, or 0 */
struct next_id {
	u64 after;
	u64 id;
};

static bool m_next(struct ed *e, const struct hit *t, u64 arg)
{
	struct next_id *n = (struct next_id *)(uintptr_t)arg;
	u64 id = refs_le64(t->key + 8);

	if (id < 0x600 || id <= n->after)
		return false;
	n->id = id;
	return true;
}

/* The first row of any directory from @first on that @match takes */
static int dir_find(struct ed *e, struct path *p, u64 first, match_t match,
		    u64 arg, struct hit *t)
{
	struct next_id n = { .after = first - 1 };
	int ret;

	for (;;) {
		ret = find_global(e, p, ROOT_OBJ, m_next, (uintptr_t)&n, t);
		path_free(p);
		if (ret)
			return ret;
		ret = open_object(e, p, n.id);
		if (!ret)
			ret = tree_find(e, p, match, arg, t);
		if (ret != N_A)
			return ret;
		path_free(p);
		n.after = n.id;
	}
}

/* The first directory whose root page is an inner node */
static int inner_find(struct ed *e, struct path *p)
{
	struct next_id n = { .after = 0 };
	struct hit t;
	int ret;

	for (;;) {
		ret = find_global(e, p, ROOT_OBJ, m_next, (uintptr_t)&n, &t);
		path_free(p);
		if (ret)
			return ret;
		ret = open_object(e, p, n.id);
		if (ret || top(p)[0x30 + 0xE8 + 0x0C])
			return ret;
		path_free(p);
		n.after = n.id;
	}
}

static bool is_row(const struct hit *t, u16 type, u16 sub)
{
	return refs_le16(t->key) == type && refs_le16(t->key + 2) == sub;
}

static bool m_own(struct ed *e, const struct hit *t, u64 arg)
{
	return is_row(t, 0x10, 0);
}

/* The own row of a directory that has given out a file number */
static bool m_counter(struct ed *e, const struct hit *t, u64 arg)
{
	return is_row(t, 0x10, 0) && refs_le64(SI(t->val) + 0x68) > 1;
}

static bool m_dirref(struct ed *e, const struct hit *t, u64 arg)
{
	return is_row(t, 0x30, 2);
}

static bool named_id(const struct hit *t)
{
	return is_row(t, 0x20, 0x8000) && !refs_le64(t->val);
}

static bool m_id(struct ed *e, const struct hit *t, u64 num)
{
	return named_id(t) && (!num || refs_le64(t->key + 16) == num);
}

/* The last ID row of its page */
static bool m_lastid(struct ed *e, const struct hit *t, u64 arg)
{
	struct hit n;

	if (!named_id(t) || t->i + 1 == nrows(t->h))
		return false;
	row_at(t->h, t->i + 1, &n);
	return !is_row(&n, 0x20, 0x8000);
}

/* The attribute @type of the record @v */
static bool attr(u8 *v, u32 type, struct hit *t)
{
	u32 i;

	for (i = 0; i < nrows(v + 0xA8); i++) {
		row_at(v + 0xA8, i, t);
		if (refs_le32(t->key + 8) == type)
			return true;
	}
	return false;
}

/* The stream table of a file's record */
static u8 *stream(u8 *v)
{
	struct hit a;

	return attr(v, 0x80, &a) ? a.val : NULL;
}

enum want {
	W_ANY,
	W_EMPTY,	/* no data, no other attribute */
	W_ONE,		/* no attribute but the data */
	W_PLAIN,	/* neither sparse nor with checksums, one extent or more */
	W_SPARSE,
	W_INTEG,	/* with checksums, enforced (F-V1X-038) */
	W_LEAF,		/* the extents in a page of their own, two or more */
	W_PAIR,		/* the next file's name is as long */
};

static bool lower(const u8 *name)
{
	return refs_le16(name) >= 'a' && refs_le16(name) <= 'z';
}

static u8 *ext(u8 *s);

static bool m_file(struct ed *e, const struct hit *t, u64 want)
{
	struct hit n;
	u32 at, rows;
	bool leaf;
	u8 *s;

	if (!is_row(t, 0x30, 1) || !refs_le16(t->row + 8))
		return false;
	s = stream(t->val);
	if (!s)
		return false;
	at = refs_le32(SI(t->val) + 0x20);
	leaf = s[0x88 + 0x0C];
	rows = nrows(s + 0x88);
	switch (want) {
	case W_EMPTY:
		return !leaf && !rows && nrows(t->val + 0xA8) == 1;
	case W_ONE:
		return nrows(t->val + 0xA8) == 1;
	case W_PLAIN:
		return !leaf && rows && !(at & 0x8200);
	case W_SPARSE:
		return at & 0x200;
	case W_INTEG:
		return !leaf && rows && at & 0x8000 && !(s[8] & 2);
	case W_LEAF:
		return leaf && refs_le64(s + 0x20) >= 2;
	case W_PAIR:
		if (t->i + 1 == nrows(t->h) || !lower(t->key + 4))
			return false;
		row_at(t->h, t->i + 1, &n);
		return is_row(&n, 0x30, 1) && n.klen == t->klen;
	}
	return true;
}

/* A plain file that does not start at @block */
static bool m_other(struct ed *e, const struct hit *t, u64 block)
{
	return m_file(e, t, W_PLAIN) &&
	       refs_le64(ext(stream(t->val)) + 0x10) != block;
}

static int file(struct ed *e, struct path *p, enum want kind, struct hit *t)
{
	return dir_find(e, p, 0x600, m_file, kind, t);
}

/* ---- the allocators ---- */

static bool rbit(const struct hit *t, u32 i)
{
	return t->val[refs_le32(t->val + 0x30) + i / 8] & (1 << (i % 8));
}

static bool m_covers(struct ed *e, const struct hit *t, u64 block)
{
	return block >= refs_le64(t->val) &&
	       block - refs_le64(t->val) < refs_le64(t->val + 8);
}

/* Set or clear the bit of @block, with the words that count bits */
static int al_set(struct ed *e, int root, u64 block, bool on)
{
	u32 i, bits, run = 0, best = 0, from = 0, clear = 0;
	struct path p;
	struct hit t;
	u8 *bm;
	int ret = find_global(e, &p, root, m_covers, block, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	i = (block - refs_le64(t.val)) >> refs_le32(t.val + 0x18);
	bm = t.val + refs_le32(t.val + 0x30);
	bm[i / 8] &= ~(1 << (i % 8));
	if (on)
		bm[i / 8] |= 1 << (i % 8);
	bits = refs_le32(t.val + 0x14);
	for (i = 0; i < bits; i++) {
		if (rbit(&t, i)) {
			run = 0;
			continue;
		}
		clear++;
		if (++run > best) {
			best = run;
			from = i + 1 - run;
		}
	}
	rb_put32(t.val + 0x1C, clear);
	rb_put32(t.val + 0x20, from);
	rb_put32(t.val + 0x24, best);
	return seal(e, &p);
}

/* The first clear bit of a table, as a block */
static bool m_free(struct ed *e, const struct hit *t, u64 arg)
{
	u32 i;

	for (i = 0; i < refs_le32(t->val + 0x14); i++)
		if (!rbit(t, i)) {
			*(u64 *)(uintptr_t)arg = refs_le64(t->val) +
				((u64)i << refs_le32(t->val + 0x18));
			return true;
		}
	return false;
}

/* The first clear bit of a 0x0C run behind format's first one */
static bool m_free_block(struct ed *e, const struct hit *t, u64 arg)
{
	return refs_le64(t->val) && m_free(e, t, arg);
}

/* The first whole cluster of a 0x0C run without a bit */
static bool m_free4(struct ed *e, const struct hit *t, u64 arg)
{
	u32 i;

	for (i = 0; i + 4 <= refs_le32(t->val + 0x14); i += 4)
		if (!rbit(t, i) && !rbit(t, i + 1) && !rbit(t, i + 2) &&
		    !rbit(t, i + 3)) {
			*(u64 *)(uintptr_t)arg = refs_le64(t->val) + i;
			return true;
		}
	return false;
}

static int al_find(struct ed *e, int root, match_t match, u64 *block)
{
	struct path p;
	struct hit t;
	int ret = find_global(e, &p, root, match, (uintptr_t)block, &t);

	path_free(&p);
	return ret;
}

/* ---- second roots ---- */

/* The words of the row @v and of the root @r2 after a change of the bitmap */
static void r2_words(u8 *r2, u8 *v)
{
	u32 i, run = 0, best = 0, from = 0, clear = 0;

	for (i = 0; i < 4; i++) {
		if (v[0x38] & (1 << i)) {
			run = 0;
			continue;
		}
		clear++;
		if (++run > best) {
			best = run;
			from = i + 1 - run;
		}
	}
	add32(r2 + 0x30, clear - refs_le32(v + 0x1C));
	rb_put32(v + 0x1C, clear);
	rb_put32(v + 0x20, from);
	rb_put32(v + 0x24, best);
}

/* The bit of @block in the second root at @r2: 0, or N_A without its row */
static int r2_set(u8 *r2, u64 block, bool on)
{
	u8 *h = r2 + 0x38;
	struct hit t;
	u32 i;

	for (i = 0; !h[0x0C] && i < nrows(h); i++) {
		row_at(h, i, &t);
		if (refs_le64(t.val) != block / 4 * 4)
			continue;
		t.val[0x38] &= ~(1 << (block % 4));
		if (on)
			t.val[0x38] |= 1 << (block % 4);
		r2_words(r2, t.val);
		return 0;
	}
	return N_A;
}

/* The first clear bit of the second root at @r2 */
static int r2_free(u8 *r2, u64 *block)
{
	u8 *h = r2 + 0x38;
	struct hit t;
	u32 i, k;

	for (i = 0; !h[0x0C] && i < nrows(h); i++) {
		row_at(h, i, &t);
		for (k = 0; k < 4; k++)
			if (!(t.val[0x38] & (1 << k))) {
				*block = refs_le64(t.val) + k;
				return 0;
			}
	}
	return N_A;
}

/* A row for @cluster (its first block) without a page: 0 or N_A */
static int r2_add(u8 *r2, u64 cluster)
{
	u8 v[0x40] = { 0 };

	rb_put64(v, cluster);
	rb_put64(v + 8, 4);
	rb_put32(v + 0x10, 0x40);
	rb_put32(v + 0x14, 4);
	rb_put32(v + 0x1C, 4);
	rb_put32(v + 0x24, 4);
	rb_put32(v + 0x28, 1);
	rb_put32(v + 0x30, 0x38);
	rb_put32(v + 0x34, 8);
	if (r2[0x38 + 0x0C] || !insert(r2 + 0x38, v, sizeof(v)))
		return N_A;
	add32(r2 + 0x20, 1);
	add32(r2 + 0x28, 4);
	add32(r2 + 0x30, 4);
	return 0;
}

/* The key index at @h, 8 bytes further to the front */
static int shift_index(u8 *h)
{
	u32 ks = refs_le32(h + 0x10);

	if (ks - refs_le32(h + 4) < 8)
		return N_A;
	memmove(h + ks - 8, h + ks, 4 * nrows(h));
	add32(h + 0x10, -8);
	add32(h + 0x18, -8);
	add32(h + 8, -8);
	return 0;
}

/* ---- the faults: each returns 0, N_A or an error ---- */

/* Edits of one block without a tree: superblocks, checkpoints, boot sector */
static int edit_block(struct ed *e, u64 block, u32 off, u32 val, u32 ref)
{
	u8 *pg = malloc(BS);
	int ret = pg ? rd(e, block, pg) : -ENOMEM;

	if (!ret) {
		rb_put32(pg + off, val);
		if (ref)
			self_seal(pg, ref);
		ret = wr(e, block, pg);
	}
	free(pg);
	return ret;
}

static int set_vbr_flags(struct ed *e, u32 flags)
{
	u8 *pg = malloc(BS);
	int ret = pg ? rd(e, 0, pg) : -ENOMEM;

	if (!ret) {
		rb_put32(pg + REFS_VBR_FLAGS_OFF, flags);
		rb_vbr_fix_csum(pg);
		ret = wr(e, 0, pg);
	}
	free(pg);
	return ret;
}

static int f_vbr_mixed(struct ed *e)
{
	return e->minor == 1 && !e->flags ? set_vbr_flags(e, 6) : N_A;
}

static int f_vbr_flags(struct ed *e)
{
	return e->minor == 2 ? set_vbr_flags(e, 0) : N_A;
}

static int f_sb_bad(struct ed *e)
{
	return edit_block(e, e->nblocks - 3, 0x2000, 0x5A5A5A5A, 0);
}

static int f_sb_form(struct ed *e)
{
	return edit_block(e, e->nblocks - 3, 0x18, 1, 0xB0);
}

static int f_sb_differ(struct ed *e)
{
	return edit_block(e, e->nblocks - 2, REFS_V1X_SUPB_GUID_OFF,
			  0x12345678, 0xB0);
}

static int f_ck_bad(struct ed *e)
{
	return edit_block(e, e->sb_ck[!e->newest], 0x2000, 0x5A5A5A5A, 0);
}

static int f_ck_form(struct ed *e)
{
	return edit_block(e, e->sb_ck[e->newest], 0x50, 1, 0x80);
}

static int f_ck_version(struct ed *e)
{
	if (e->minor == 1 && e->flags)
		return N_A;
	return edit_block(e, e->sb_ck[e->newest], 0x34,
			  1 | (3 - e->minor) << 16, 0x80);
}

static int f_payload(struct ed *e)
{
	return edit_block(e, e->sb_ck[!e->newest], 0x4C, 0, 0x80);
}

static int f_slots(struct ed *e)
{
	u64 b = e->sb_ck[!e->newest];
	int ret = edit_block(e, b, 0x08, e->clock - 2, 0);

	return ret ? ret : edit_block(e, b, 0x40, e->clock - 2, 0x80);
}

/* A word of a page of the root directory's tree */
static int root_page(struct ed *e, u32 off, u32 val, bool csum)
{
	struct path p;
	u64 block;
	int ret = open_object(e, &p, 0x600);

	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put32(top(&p) + off, val);
	if (csum)
		return seal(e, &p);
	block = p.lv[p.n - 1].block;
	ret = wr(e, block, top(&p));
	path_free(&p);
	return ret;
}

static int f_clock(struct ed *e)
{
	return root_page(e, 0x08, e->clock + 1, true);
}

static int f_read(struct ed *e)
{
	struct path p;
	int ret = open_object(e, &p, 0x600);

	if (!ret)
		e->bad = p.lv[p.n - 1].block;
	path_free(&p);
	return ret;
}

static int f_ref(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = obj_row(e, &p, 0x600, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	t.val[0x0A] = 1;
	return seal(e, &p);
}

static int f_range_page(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = obj_row(e, &p, 0x600, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put64(t.val, e->nblocks);
	return seal(e, &p);
}

static int f_crc(struct ed *e)
{
	return root_page(e, 0x2C00, 0x5A5A5A5A, false);
}

static int f_hdr_block(struct ed *e)
{
	return root_page(e, 0, 0x5A, true);
}

static int f_hdr(struct ed *e)
{
	return root_page(e, 0x20, 2, true);
}

static int f_owner(struct ed *e)
{
	return root_page(e, 0x18, 0x601, true);
}

static int f_rows_dir(struct ed *e)
{
	return root_page(e, 0x30 + 0x20, 0x777, true);
}

static int f_iroot(struct ed *e)
{
	return root_page(e, 0x30 + 0x14, 1, true);
}

static int f_iroot_size(struct ed *e)
{
	return root_page(e, 0x30, 0xF0, true);
}

static int f_below(struct ed *e)
{
	return root_page(e, 0x30 + 0x18, 7, true);
}

static int f_ihdr(struct ed *e)
{
	return root_page(e, 0x30 + 0xE8, 0x28, true);
}

/* Both rows of an inner node lead to the first page */
static int f_twice(struct ed *e)
{
	struct path p;
	struct hit a, b;
	int ret = inner_find(e, &p);

	if (ret) {
		path_free(&p);
		return ret;
	}
	row_at(top(&p) + 0x30 + 0xE8, 0, &a);
	row_at(top(&p) + 0x30 + 0xE8, 1, &b);
	memcpy(b.val, a.val, REFLEN);
	return seal(e, &p);
}

static int f_pgroot(struct ed *e)
{
	struct path p;
	struct hit a;
	int ret = inner_find(e, &p);

	if (!ret) {
		row_at(top(&p) + 0x30 + 0xE8, 0, &a);
		ret = push(e, &p, a.val - top(&p), 0x38);
	}
	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put32(top(&p) + 0x30, 0x10);
	return seal(e, &p);
}

/* The first separator just below the key it was taken from */
static int f_bounds(struct ed *e)
{
	struct path p;
	struct hit a;
	int ret = inner_find(e, &p);

	if (ret) {
		path_free(&p);
		return ret;
	}
	row_at(top(&p) + 0x30 + 0xE8, 0, &a);
	if (refs_le16(a.key) == 0x20)
		rb_put64(a.key + 16, refs_le64(a.key + 16) - 1);
	else
		rb_put16(a.key + a.klen - 2, refs_le16(a.key + a.klen - 2) - 1);
	return seal(e, &p);
}

static int f_inner_flag(struct ed *e)
{
	struct path p;
	struct hit a;
	int ret = inner_find(e, &p);

	if (ret) {
		path_free(&p);
		return ret;
	}
	row_at(top(&p) + 0x30 + 0xE8, nrows(top(&p) + 0x30 + 0xE8) - 1, &a);
	rb_put16(a.row + 8, 0);
	return seal(e, &p);
}

static int f_rows_global(struct ed *e)
{
	struct path p;
	int ret = open_global(e, &p, ROOT_SCHEMA);

	if (ret) {
		path_free(&p);
		return ret;
	}
	add32(top(&p) + 0x30 + 0x20, 1);
	return seal(e, &p);
}

/* The count of the object table: too high, and too low as Windows leaves it */
static int rows_obj(struct ed *e, u32 by)
{
	struct path p;
	int ret = open_global(e, &p, ROOT_OBJ);

	if (ret) {
		path_free(&p);
		return ret;
	}
	add32(top(&p) + 0x30 + 0x20, by);
	return seal(e, &p);
}

static int f_rows_obj_high(struct ed *e)
{
	return rows_obj(e, 1);
}

static int f_rows_obj_low(struct ed *e)
{
	return rows_obj(e, ~0U);
}

/* An edit in the page of a row, with new checksums after it */
enum edit {
	E_NODEFL, E_FREE, E_NAMED_TWICE, E_DEAD, E_DEAD_OK, E_ODD, E_ROWFLAG,
	E_ORDER,
};

static int leaf_edit(struct ed *e, enum edit what)
{
	struct path p;
	struct hit t, n;
	int ret = dir_find(e, &p, 0x600, m_id, 0, &t);
	u32 re, len;

	if (ret) {
		path_free(&p);
		return ret;
	}
	switch (what) {
	case E_NODEFL:
		t.h[0x0D] ^= 4;
		break;
	case E_FREE:
		add32(t.h + 8, 8);
		break;
	case E_NAMED_TWICE:
		memcpy(t.h + entry(t.h, 1), t.h + entry(t.h, 0), 4);
		break;
	case E_DEAD:
	case E_DEAD_OK:
	case E_ODD:
		/* a row the key index does not name; its bytes count as free */
		re = refs_le32(t.h + 4);
		if (refs_le32(t.h + 0x10) - re < 0x12) {
			path_free(&p);
			return N_A;
		}
		len = what == E_ODD ? 0x12 : 0x10;
		memset(t.h + re, 0, len);
		rb_put32(t.h + re, len);
		rb_put16(t.h + re + 4, 0x10);
		rb_put16(t.h + re + 8, what == E_DEAD ? 0 : 0x4);
		rb_put16(t.h + re + 0x0A, 0x10);
		add32(t.h + 4, len);
		break;
	case E_ROWFLAG:
		rb_put16(t.row + 8, 0x10);
		break;
	case E_ORDER:
		row_at(t.h, t.i + 1, &n);
		if (!named_id(&n)) {
			path_free(&p);
			return N_A;
		}
		swap_entries(t.h, t.i);
		break;
	}
	return seal(e, &p);
}

static int f_nodefl(struct ed *e)
{
	return leaf_edit(e, E_NODEFL);
}

static int f_free(struct ed *e)
{
	return leaf_edit(e, E_FREE);
}

static int f_row(struct ed *e)
{
	return leaf_edit(e, E_NAMED_TWICE);
}

static int f_dead(struct ed *e)
{
	return leaf_edit(e, E_DEAD);
}

static int f_odd(struct ed *e)
{
	return leaf_edit(e, E_ODD);
}

static int f_rowflag(struct ed *e)
{
	return leaf_edit(e, E_ROWFLAG);
}

static int f_order(struct ed *e)
{
	return leaf_edit(e, E_ORDER);
}

static int f_order_sd(struct ed *e)
{
	struct path p;
	int ret = open_object(e, &p, 0x530);

	if (ret || nrows(top(&p) + 0x30 + 0xE8) < 2 ||
	    top(&p)[0x30 + 0xE8 + 0x0C]) {
		path_free(&p);
		return ret ? ret : N_A;
	}
	swap_entries(top(&p) + 0x30 + 0xE8, 0);
	return seal(e, &p);
}

static int sd_edit(struct ed *e, bool key)
{
	struct path p;
	struct hit t;
	int ret = open_object(e, &p, 0x530);

	if (!ret)
		ret = tree_find(e, &p, m_any, 0, &t);
	if (ret) {
		path_free(&p);
		return ret;
	}
	if (key)
		rb_put64(t.key, t.vlen + 4);
	else
		t.val[t.vlen - 1] ^= 1;
	return seal(e, &p);
}

static int f_sdkey(struct ed *e)
{
	return sd_edit(e, true);
}

static int f_sdhash(struct ed *e)
{
	return sd_edit(e, false);
}

/* The second root of the root directory's page, and its first row */
enum r2 {
	Q_ROOT, Q_ROW, Q_BITS, Q_COUNT, Q_BLOCKS, Q_CLEAR, Q_KIDX, Q_PAGE,
	Q_STALE, Q_ELSEWHERE, Q_TWICE, Q_EXTENT, Q_FIRST_KIDX,
};

static int r2_change(struct ed *e, u8 *pg, u64 self, enum r2 what, u64 other)
{
	u8 *r2 = pg + PAGE_ROOT2;
	struct hit t;
	u64 b;
	int ret;

	if (what == Q_FIRST_KIDX)
		return shift_index(pg + 0x30 + 0xE8);
	if (r2[0x38 + 0x0C])
		return N_A;
	row_at(r2 + 0x38, 0, &t);
	switch (what) {
	case Q_ROOT:
		rb_put32(r2 + 8, 0);
		break;
	case Q_ROW:
		rb_put32(t.val + 0x28, 2);
		break;
	case Q_BITS:
		add32(t.val + 0x24, 1);
		break;
	case Q_COUNT:
		add32(r2 + 0x20, 1);
		break;
	case Q_BLOCKS:
		add32(r2 + 0x28, 4);
		break;
	case Q_CLEAR:
		add32(r2 + 0x30, 1);
		break;
	case Q_KIDX:
		return shift_index(r2 + 0x38);
	case Q_PAGE:
		return r2_set(r2, self, false);
	case Q_STALE:
		ret = r2_free(r2, &b);
		return ret ? ret : r2_set(r2, b, true);
	case Q_ELSEWHERE:
		if (nrows(r2 + 0x38) != 1)
			return N_A;
		rb_put64(t.val, other);
		break;
	default:
		return r2_add(r2, other);
	}
	return 0;
}

static int r2_edit(struct ed *e, enum r2 what)
{
	u64 other = 0;
	struct path p;
	struct hit t;
	int ret = 0;

	if (what == Q_ELSEWHERE) {
		ret = al_find(e, ROOT_0D, m_free, &other);
		if (!ret)
			ret = al_set(e, ROOT_0D, other, true);
	} else if (what == Q_TWICE) {
		ret = open_object(e, &p, 0x701);
		if (!ret)
			other = p.lv[p.n - 1].block / 4 * 4;
		path_free(&p);
	} else if (what == Q_EXTENT) {
		ret = file(e, &p, W_PLAIN, &t);
		if (!ret)
			other = refs_le64(ext(stream(t.val)) + 0x10);
		path_free(&p);
	}
	if (ret)
		return ret;
	ret = open_object(e, &p, 0x600);
	if (!ret)
		ret = r2_change(e, top(&p), p.lv[p.n - 1].block, what, other);
	if (ret) {
		path_free(&p);
		return ret;
	}
	return seal(e, &p);
}

static int f_r2_root(struct ed *e)
{
	return r2_edit(e, Q_ROOT);
}

static int f_r2_row(struct ed *e)
{
	return r2_edit(e, Q_ROW);
}

static int f_r2_bits(struct ed *e)
{
	return r2_edit(e, Q_BITS);
}

static int f_r2_count(struct ed *e)
{
	return r2_edit(e, Q_COUNT);
}

static int f_r2_blocks(struct ed *e)
{
	return r2_edit(e, Q_BLOCKS);
}

static int f_r2_clear(struct ed *e)
{
	return r2_edit(e, Q_CLEAR);
}

static int f_r2_kidx(struct ed *e)
{
	return r2_edit(e, Q_KIDX);
}

static int f_r2_page(struct ed *e)
{
	return r2_edit(e, Q_PAGE);
}

static int f_r2_stale(struct ed *e)
{
	return r2_edit(e, Q_STALE);
}

static int f_r2_elsewhere(struct ed *e)
{
	return r2_edit(e, Q_ELSEWHERE);
}

static int f_r2_twice(struct ed *e)
{
	return r2_edit(e, Q_TWICE);
}

static int f_r2_extent(struct ed *e)
{
	return r2_edit(e, Q_EXTENT);
}

static int f_kidx(struct ed *e)
{
	return r2_edit(e, Q_FIRST_KIDX);
}

/* One more cluster for the root directory, without a page: no fault */
static int spare_cluster(struct ed *e)
{
	struct path p;
	u64 b = 0;
	int ret = al_find(e, ROOT_0D, m_free, &b);

	if (!ret)
		ret = al_set(e, ROOT_0D, b, true);
	if (ret)
		return ret;
	ret = open_object(e, &p, 0x600);
	if (!ret)
		ret = r2_add(top(&p) + PAGE_ROOT2, b);
	if (ret) {
		path_free(&p);
		return ret;
	}
	return seal(e, &p);
}

/* A second root in a page of its own: that page is one of the table's too */
static int f_r2_leaf(struct ed *e)
{
	struct next_id n = { .after = 0 };
	struct path p;
	struct hit t;
	u8 *h;
	int ret;

	for (;;) {
		ret = find_global(e, &p, ROOT_OBJ, m_next, (uintptr_t)&n, &t);
		path_free(&p);
		if (!ret)
			ret = open_object(e, &p, n.id);
		if (ret) {
			path_free(&p);
			return ret;
		}
		h = top(&p) + PAGE_ROOT2 + 0x38;
		if (h[0x0C])
			break;
		path_free(&p);
		n.after = n.id;
	}
	row_at(h, 0, &t);
	ret = push(e, &p, t.val - top(&p), 0x38);
	if (!ret) {
		u64 self = p.lv[p.n - 1].block;
		u8 sums[0x38] = { 0 };
		u32 i;

		ret = N_A;
		for (i = 0; i < nrows(top(&p) + 0x38); i++) {
			row_at(top(&p) + 0x38, i, &t);
			if (refs_le64(t.val) != self / 4 * 4)
				continue;
			t.val[0x38] &= ~(1 << (self % 4));
			r2_words(sums, t.val);
			add32(p.lv[p.n - 2].pg + PAGE_ROOT2 + 0x30, 1);
			ret = 0;
		}
	}
	if (ret) {
		path_free(&p);
		return ret;
	}
	return seal(e, &p);
}

/* Two neighbours whose names differ in the case of one letter */
static int f_samename(struct ed *e)
{
	struct path p;
	struct hit t, n;
	u8 name[512];
	u32 len;
	u64 dir, num;
	int ret = file(e, &p, W_PAIR, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	row_at(t.h, t.i + 1, &n);
	len = t.klen - 4;
	memcpy(name, t.key + 4, len);
	rb_put16(name, refs_le16(name) - 0x20);
	memcpy(n.key + 4, name, len);
	/* the capital sorts behind */
	dir = refs_le64(top(&p) + 0x18);
	num = refs_le64(SI(n.val) + 0x30);
	ret = seal(e, &p);
	if (ret)
		return ret;
	ret = open_object(e, &p, dir);
	if (!ret)
		ret = tree_find(e, &p, m_id, num, &t);
	if (ret) {
		path_free(&p);
		return ret;
	}
	memcpy(t.val + 0x0C, name, len);
	return seal(e, &p);
}

static bool m_dirname(struct ed *e, const struct hit *t, u64 arg)
{
	return is_row(t, 0x30, 1) && lower(t->key + 4);
}

/*
 * A separator that is no name of the directory, as Windows makes them up: the
 * first name behind it with a capital, so only the tie rule leads there
 */
static int made_up(struct ed *e)
{
	struct path p;
	struct hit a, b;
	int ret = inner_find(e, &p);
	u32 h = p.lv[p.n - 1].node;

	if (ret)
		goto out;
	row_at(top(&p) + h, 1, &a);
	ret = push(e, &p, a.val - top(&p), 0x38);
	if (ret)
		goto out;
	ret = N_A;
	row_at(top(&p) + 0x38, 0, &b);
	row_at(p.lv[p.n - 2].pg + h, 0, &a);
	if (!m_dirname(e, &b, 0) || !m_dirname(e, &a, 0) || a.klen != b.klen ||
	    refs_le16(a.key + 4) != refs_le16(b.key + 4))
		goto out;
	memcpy(a.key, b.key, b.klen);
	rb_put16(a.key + 4, refs_le16(b.key + 4) - 0x20);
	return seal(e, &p);
out:
	path_free(&p);
	return ret;
}

static int f_hidden(struct ed *e)
{
	return e->minor == 1 ? made_up(e) : N_A;
}

/* ---- faults in records and their streams ---- */

static int with_file(struct ed *e, enum want kind,
		     int (*edit)(struct ed *e, struct hit *t, u8 *s))
{
	struct path p;
	struct hit t;
	int ret = file(e, &p, kind, &t);

	if (!ret)
		ret = edit(e, &t, stream(t.val));
	if (ret) {
		path_free(&p);
		return ret;
	}
	return seal(e, &p);
}

#define FILE_FAULT(fn, want, body)					\
static int fn##_edit(struct ed *e, struct hit *t, u8 *s)		\
{									\
	u8 *si = SI(t->val);						\
									\
	(void)si;							\
	body;								\
	return 0;							\
}									\
static int fn(struct ed *e)						\
{									\
	return with_file(e, want, fn##_edit);				\
}

/* The first extent row of a stream table without pages */
static u8 *ext(u8 *s)
{
	struct hit t;

	row_at(s + 0x88, 0, &t);
	return t.val;
}

FILE_FAULT(f_rows_leaf, W_PLAIN, rb_put64(s + 0x20, 1))
FILE_FAULT(f_rows_filerec, W_PLAIN, rb_put64(t->val + 0x20, 1))
FILE_FAULT(f_rows_minus, W_PLAIN, rb_put64(s + 0x20, U64_MAX);
	   rb_put64(t->val + 0x20, U64_MAX))
FILE_FAULT(f_rows_stream, W_LEAF, add32(s + 0x20, 1))
FILE_FAULT(f_rowflag8, W_ANY, rb_put16(t->row + 8, 0))
FILE_FAULT(f_rec, W_ANY, add32(t->row + 0x0C, -8))
FILE_FAULT(f_rec2, W_ANY, rb_put32(t->val + REC_ROOT2, 0x30))
FILE_FAULT(f_rec2_count, W_LEAF, rb_put64(t->val + REC_ROOT2 + 0x20, 77))
FILE_FAULT(f_rec2_exact, W_LEAF,
	   rb_put64(t->val + REC_ROOT2 + 0x20, nrows(t->val + REC_ROOT2 + 0x38)))
FILE_FAULT(f_rec_kidx, W_EMPTY, return shift_index(t->val + 0xA8))
FILE_FAULT(f_streamfl, W_PLAIN, s[0x28] = 2)
FILE_FAULT(f_spalloc, W_SPARSE, add32(si + 0x48, 0x10000))
FILE_FAULT(f_reparse, W_ANY, rb_put32(si + 0x20, refs_le32(si + 0x20) | 0x400))
FILE_FAULT(f_links, W_ANY, rb_put16(si + 0x70, 2))
FILE_FAULT(f_size, W_PLAIN, add32(si + 0x40, -1))
FILE_FAULT(f_allocsz, W_PLAIN, add32(s + 0x34, 0x10000))
FILE_FAULT(f_sialloc, W_PLAIN, add32(si + 0x48, 0x10000))
FILE_FAULT(f_vdl, W_PLAIN, rb_put64(s + 0x44, refs_le64(s + 0x3C) + 1))
FILE_FAULT(f_extsz, W_SPARSE, add32(s + 0x4C, 0x10000); add32(si + 0x48, 0x10000))
FILE_FAULT(f_sparse, W_PLAIN, s[0x2B] ^= 0x80)
FILE_FAULT(f_oldalloc, W_PLAIN, rb_put64(s + 0x4C, refs_le64(s + 0x34) + 0x10000))
FILE_FAULT(f_cleared, W_PLAIN, rb_put64(s + 0x4C, refs_le64(s + 0x34)))
FILE_FAULT(f_siflag, W_ANY, rb_put32(si + 0x24, 1))
FILE_FAULT(f_extent, W_PLAIN, ext(s)[0x1B] = 4)
FILE_FAULT(f_range_ext, W_PLAIN, rb_put64(ext(s) + 0x10, e->nblocks))
FILE_FAULT(f_integ, W_PLAIN, rb_put32(si + 0x20, refs_le32(si + 0x20) | 0x8000))
FILE_FAULT(f_sdref, W_ANY, rb_put32(si + 0x38, refs_le32(si + 0x38) ^ 0x5A))
FILE_FAULT(f_dirkey, W_ANY, rb_put16(t->key + 2, 3))

/* 1.1 cannot clear the sparse flag, so nothing leaves the word there */
static int f_cleared11(struct ed *e)
{
	return e->minor == 1 && !e->flags ? f_cleared(e) : N_A;
}

/* A reparse point of an invented tag, the record's copy @off by one */
static int reparse(struct hit *t, u32 off)
{
	static const u8 key[14] = { 24, 0, 0, 0, 0, 0, 0, 0, 0xC0 };
	u8 val[24] = { 0 };

	rb_put32(val + 4, 12);
	rb_put32(val + 8, 0x0C);
	rb_put32(val + 0x0C, 0xABCD);
	rb_put16(val + 0x10, 4);
	rb_put32(SI(t->val) + 0x20, refs_le32(SI(t->val) + 0x20) | 0x400);
	rb_put32(SI(t->val) + 0x60, 0xABCD);
	rb_put32(SI(t->val) + 0x64, 0xABCD + off);
	return append(t->val + 0xA8, key, 14, val, sizeof(val), 0) ? 0 : N_A;
}

FILE_FAULT(f_reparse_ok, W_EMPTY, return reparse(t, 0))
FILE_FAULT(f_tag, W_EMPTY, return reparse(t, 1))

/* A file that names itself like its neighbour in the ID */
static int f_fnumdup_edit(struct ed *e, struct hit *t, u8 *s)
{
	struct hit n;

	row_at(t->h, t->i + 1, &n);
	memcpy(SI(n.val) + 0x28, SI(t->val) + 0x28, 16);
	return 0;
}

static int f_fnumdup(struct ed *e)
{
	return with_file(e, W_PAIR, f_fnumdup_edit);
}

/* A named stream in a 1.1 record */
static int f_attr11_edit(struct ed *e, struct hit *t, u8 *s)
{
	static const u8 key[14] = { 0x40, 0, 0, 0, 0, 0, 0, 0, 0xB0, 0, 0, 0,
				    'x', 0 };
	u8 val[0x40] = { 0 };

	if (e->minor != 1 || e->flags)
		return N_A;
	return append(t->val + 0xA8, key, 14, val, sizeof(val), 0) ? 0 : N_A;
}

static int f_attr11(struct ed *e)
{
	return with_file(e, W_ONE, f_attr11_edit);
}

/* The data of a file with checksums changed below them */
static int data_flip(struct ed *e, bool off)
{
	struct path p;
	struct hit t;
	u64 block;
	u8 *s;
	int ret = file(e, &p, W_INTEG, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	s = stream(t.val);
	block = refs_le64(ext(s) + 0x10);
	if (off)
		rb_put32(s + 8, refs_le32(s + 8) | 2);
	ret = seal(e, &p);
	return ret ? ret : edit_block(e, block, 0x100, 0x5A5A5A5A, 0);
}

static int f_datacrc(struct ed *e)
{
	return data_flip(e, false);
}

static int f_datacrc_off(struct ed *e)
{
	return data_flip(e, true);
}

/* A file whose data lies in another file's clusters */
static int f_overlap(struct ed *e)
{
	struct path p;
	struct hit t;
	u64 block = 0;
	int ret = file(e, &p, W_PLAIN, &t);

	if (!ret)
		block = refs_le64(ext(stream(t.val)) + 0x10);
	path_free(&p);
	if (!ret)
		ret = dir_find(e, &p, 0x600, m_other, block, &t);
	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put64(ext(stream(t.val)) + 0x10, block);
	return seal(e, &p);
}

/* More clusters in extents than any volume can have */
static int f_limit(struct ed *e)
{
	struct path p;
	struct hit t;
	u32 i, n;
	u8 *h;
	int ret = file(e, &p, W_LEAF, &t);

	if (!ret) {
		row_at(stream(t.val) + 0x88, 0, &t);
		ret = push(e, &p, t.val - top(&p), 0x38);
	}
	if (ret) {
		path_free(&p);
		return ret;
	}
	h = top(&p) + 0x38;
	n = nrows(h);
	for (i = 0; i < n; i++) {
		row_at(h, i, &t);
		rb_put64(t.val + 8, e->nblocks - 4);
		rb_put64(t.val + 0x10, 4);
		memcpy(t.key, t.val, 16);
	}
	if (n < 5) {
		path_free(&p);
		return N_A;
	}
	return seal(e, &p);
}

/* The last extent moved to a second leaf of the stream table */
static int f_leaves(struct ed *e)
{
	u8 *one = malloc(BS), *two = malloc(BS), refs[2][REFLEN], *h, *s;
	struct path p = { 0 };
	struct hit t, last;
	u64 b1, b2;
	u32 n;
	int ret = one && two ? 0 : -ENOMEM;

	if (!ret)
		ret = file(e, &p, W_LEAF, &t);
	if (!ret)
		ret = r2_free(t.val + REC_ROOT2, &b2);
	if (!ret)
		ret = r2_set(t.val + REC_ROOT2, b2, true);
	if (ret)
		goto out;
	s = stream(t.val);
	row_at(s + 0x88, 0, &t);
	memcpy(refs[0], t.val, REFLEN);
	memcpy(refs[1], t.val, REFLEN);
	b1 = refs_le64(refs[0]);
	ret = rd(e, b1, one);
	if (ret)
		goto out;
	memcpy(two, one, BS);
	h = two + 0x38;
	rb_put32(h + 4, 0x20);
	rb_put32(h + 0x10, refs_le32(h + 0x18));
	rb_put32(h + 0x14, 0);
	rb_put32(h + 8, refs_le32(h + 0x18) - 0x20);
	h = one + 0x38;
	n = nrows(h) - 1;
	row_at(h, n, &last);
	append(two + 0x38, last.key, last.klen, last.val, last.vlen, 0);
	/* in the first page it becomes a dead row */
	rb_put16(last.row + 8, 0x4);
	memmove(h + entry(h, 1), h + entry(h, 0), 4 * n);
	add32(h + 0x10, 4);
	rb_put32(h + 0x14, n);
	add32(h + 8, refs_le32(last.row) + 4);
	rb_put64(two, b2);
	rb_put64(refs[0] + 0x10, refs_crc64_nvme(one, BS));
	rb_put64(refs[1], b2);
	rb_put64(refs[1] + 0x10, refs_crc64_nvme(two, BS));
	h = s + 0x88;
	rb_put32(h + 4, 0x20);
	rb_put32(h + 0x10, refs_le32(h + 0x18));
	rb_put32(h + 0x14, 0);
	rb_put32(h + 8, refs_le32(h + 0x18) - 0x20);
	row_at(one + 0x38, n - 1, &last);
	append(h, last.key, 16, refs[0], REFLEN, 0);
	append(h, NULL, 0, refs[1], REFLEN, 0x2);
	rb_put32(s + 0x18, 2);
	ret = wr(e, b1, one);
	if (!ret)
		ret = wr(e, b2, two);
	if (!ret)
		ret = seal(e, &p);
out:
	path_free(&p);
	free(one);
	free(two);
	return ret;
}

/* The first free block of a record's second root, now in use */
static int rec_block(u8 *v, u64 *b)
{
	int ret = r2_free(v + REC_ROOT2, b);

	return ret ? ret : r2_set(v + REC_ROOT2, *b, true);
}

/* A named stream of @total bytes in two parts, the first of @first */
static bool parts(u8 *h, u32 first, u32 total)
{
	u8 key[18] = { 0 }, *val = calloc(1, total);
	bool ok = val;

	rb_put32(key, total);
	rb_put32(key + 8, 0xB0);
	key[12] = 'b';
	key[14] = 'i';
	key[16] = 'g';
	ok = ok && append(h, key, 18, val, first, 0);
	rb_put32(key + 4, first);
	ok = ok && append(h, key, 18, val, total - first, 0);
	free(val);
	return ok;
}

enum rec_form {
	T_LEAF,		/* the attribute rows in one page */
	T_COUNT,	/* the same, the row count one too high */
	T_INNER,	/* an inner page between, as with many rows */
	T_PARTS,	/* and a named stream in two parts */
	T_SHORT,	/* the first of them not full */
};

/* The attribute rows of a record in pages of their own (F-V1X-045 (c)) */
static int rec_tree(struct ed *e, enum rec_form form)
{
	u8 *pg = malloc(2 * BS), *in = pg ? pg + BS : NULL, ref[REFLEN], *h, *v;
	struct path p = { 0 };
	struct hit t, a;
	u32 i, n;
	u64 b, up;
	int ret = pg ? file(e, &p, W_LEAF, &t) : -ENOMEM;

	v = ret ? NULL : t.val;
	if (!ret && form >= T_PARTS && e->minor == 1)
		ret = N_A;
	if (!ret)
		ret = rec_block(v, &b);
	if (!ret && form == T_INNER)
		ret = rec_block(v, &up);
	if (ret)
		goto out;
	rb_put64(v + REC_ROOT2 + 0x20, nrows(v + REC_ROOT2 + 0x38));
	/* a reference like the one of the stream table's page */
	row_at(stream(v) + 0x88, 0, &a);
	memcpy(ref, a.val, REFLEN);
	new_page(pg, top(&p), b, 0);
	h = pg + 0x38;
	n = nrows(v + 0xA8);
	for (i = 0; i < n; i++) {
		row_at(v + 0xA8, i, &a);
		copy_row(h, &a);
	}
	/* the key of the name "big" fills 18 bytes, so 0xFE8 fit */
	if (form >= T_PARTS &&
	    !parts(h, form == T_SHORT ? 0xFE0 : 0xFE8, 5000)) {
		ret = N_A;
		goto out;
	}
	n = nrows(h);
	refer(ref, pg);
	if (form == T_INNER) {
		new_page(in, top(&p), up, 1);
		append(in + 0x38, NULL, 0, ref, REFLEN, 0x2);
		refer(ref, in);
	}
	h = v + 0xA8;
	empty_node(h, refs_le32(h + 0x18), 1);
	if (form == T_INNER)
		h[0x0C] = 2;
	append(h, NULL, 0, ref, REFLEN, 0x2);
	rb_put32(v + 0x18, form == T_INNER ? 2 : 1);
	rb_put64(v + 0x20, n + (form == T_COUNT));
	ret = wr(e, b, pg);
	if (!ret && form == T_INNER)
		ret = wr(e, up, in);
	if (!ret)
		ret = seal(e, &p);
out:
	path_free(&p);
	free(pg);
	return ret;
}

static int f_rows_rec(struct ed *e)
{
	return rec_tree(e, T_COUNT);
}

/*
 * The page of a file's stream table says folder @id; @moved: its name row is
 * written as after a move or a rename, with flags 0 (F-V1X-045 (a))
 */
static int file_page(struct ed *e, u64 id, bool moved)
{
	u8 *pg = malloc(BS);
	struct path p = { 0 };
	struct hit t, a;
	u64 b;
	int ret = pg ? file(e, &p, W_LEAF, &t) : -ENOMEM;

	if (!ret) {
		row_at(stream(t.val) + 0x88, 0, &a);
		b = refs_le64(a.val);
		ret = rd(e, b, pg);
	}
	if (!ret) {
		rb_put64(pg + 0x18, id);
		refer(a.val, pg);
		ret = wr(e, b, pg);
	}
	if (!ret && moved)
		rb_put16(t.row + 8, 0);
	if (!ret)
		ret = seal(e, &p);
	else
		path_free(&p);
	free(pg);
	return ret;
}

static int f_page_unmoved(struct ed *e)
{
	return file_page(e, 0x701, false);
}

static int f_page_none(struct ed *e)
{
	return file_page(e, 0x520, true);
}

static int f_part(struct ed *e)
{
	return rec_tree(e, T_SHORT);
}

/* A free block of a run of table 0x0C, or of the table's own cluster */
static int table_block(struct ed *e, int root, u64 *b)
{
	struct path p;
	int ret;

	if (root >= ROOT_0E && root <= ROOT_0C) {
		ret = al_find(e, ROOT_0C, m_free_block, b);
		return ret ? ret : al_set(e, ROOT_0C, *b, true);
	}
	ret = open_global(e, &p, root);
	if (!ret)
		ret = r2_free(top(&p) + GLOBAL_ROOT2, b);
	if (!ret)
		ret = r2_set(top(&p) + GLOBAL_ROOT2, *b, true);
	if (ret) {
		path_free(&p);
		return ret;
	}
	return seal(e, &p);
}

/*
 * The separators of an allocator table (F-V1X-061): the last block of the
 * left page and a 1, or what is wrong with them
 */
enum sep { SEP_OK, SEP_HIGHER, SEP_LOW, SEP_WORD, SEP_RIGHT };

/*
 * A table of one page grown to two leaves, all rows in the first of them (or
 * with SEP_RIGHT the last one in the second)
 */
static int grow(struct ed *e, int root, enum sep sep)
{
	u8 *one = malloc(2 * BS), *two = one ? one + BS : NULL, ref[2][REFLEN];
	struct path p = { 0 };
	struct hit t = { 0 };
	u8 key[64], *h;
	u64 b[2];
	u32 i, n;
	int ret = one ? table_block(e, root, &b[0]) : -ENOMEM;

	if (!ret)
		ret = table_block(e, root, &b[1]);
	if (!ret)
		ret = open_global(e, &p, root);
	h = ret ? NULL : top(&p) + p.lv[p.n - 1].node;
	if (!ret && (h[0x0C] || !nrows(h)))
		ret = N_A;
	if (ret)
		goto out;
	new_page(one, top(&p), b[0], 0);
	new_page(two, top(&p), b[1], 0);
	n = nrows(h);
	for (i = 0; i < n; i++) {
		row_at(h, i, &t);
		if (!copy_row((sep == SEP_RIGHT && i == n - 1 ? two : one) +
			      0x38, &t)) {
			ret = N_A;
			goto out;
		}
	}
	for (i = 0; i < 2; i++) {
		memcpy(ref[i], p.lv[0].pg + p.lv[0].ref, REFLEN);
		refer(ref[i], i ? two : one);
	}
	row_at(one + 0x38, nrows(one + 0x38) - 1, &t);
	memcpy(key, t.key, t.klen);
	if (root >= ROOT_0E && root <= ROOT_0C) {
		if (sep == SEP_RIGHT)
			row_at(two + 0x38, 0, &t);
		rb_put64(key, refs_le64(t.key) + (sep == SEP_RIGHT ? 0 :
			 refs_le64(t.key + 8) - 1 + (sep == SEP_HIGHER) -
			 (sep == SEP_LOW)));
		rb_put64(key + 8, 1 + (sep == SEP_WORD));
	}
	empty_node(h, refs_le32(h + 0x18), 1);
	append(h, key, t.klen, ref[0], REFLEN, 0);
	append(h, NULL, 0, ref[1], REFLEN, 0x2);
	rb_put32(top(&p) + 0x30 + 0x18, 2);
	ret = wr(e, b[0], one);
	if (!ret)
		ret = wr(e, b[1], two);
	if (!ret)
		ret = seal(e, &p);
out:
	path_free(&p);
	free(one);
	return ret;
}

static int f_empty(struct ed *e)
{
	return grow(e, ROOT_SCHEMA, SEP_OK);
}

static int f_sep_low(struct ed *e)
{
	return grow(e, ROOT_0D, SEP_LOW);
}

static int f_sep_word(struct ed *e)
{
	return grow(e, ROOT_0D, SEP_WORD);
}

static int f_sep_right(struct ed *e)
{
	return grow(e, ROOT_0C, SEP_RIGHT);
}

/* ---- the change journal ---- */

static bool m_journal(struct ed *e, const struct hit *t, u64 arg)
{
	return is_row(t, 0x30, 1) && refs_le64(SI(t->val) + 0x30) == 0x500;
}

enum journal { J_FORM, J_MAX, J_SIZE, J_USN };

static int journal_edit(struct ed *e, enum journal what)
{
	struct path p;
	struct hit t, a;
	int ret = open_object(e, &p, 0x520);

	if (!ret)
		ret = tree_find(e, &p, m_journal, 0, &t);
	if (!ret && !attr(t.val, 0xF0, &a))
		ret = N_A;
	if (ret) {
		path_free(&p);
		return ret;
	}
	switch (what) {
	case J_FORM:
		add32(a.val + 4, 1);
		break;
	case J_MAX:
		add32(a.val + 0x0C, 0x10000);
		break;
	case J_SIZE:
		rb_put64(SI(t.val) + 0x40, refs_le64(stream(t.val) + 0x3C));
		break;
	case J_USN:
		add32(SI(t.val) + 0x50, 8);
		break;
	}
	return seal(e, &p);
}

static int f_journal_form(struct ed *e)
{
	return journal_edit(e, J_FORM);
}

static int f_journal_max(struct ed *e)
{
	return journal_edit(e, J_MAX);
}

static int f_journal_size(struct ed *e)
{
	return journal_edit(e, J_SIZE);
}

static int f_journal_usn(struct ed *e)
{
	return journal_edit(e, J_USN);
}

/* ---- faults in directories ---- */

/* The own row of the first directory below the root, and what to change */
enum own {
	O_SI, O_PARENT, O_BODY90, O_ORDER, O_ATTR, O_SPLIT, O_FNUM, O_INTEG,
	O_FNUM_FWD, O_NOINTEG, O_REMOVED, O_FLAGS, O_KEPT, O_DOT,
	O_ROWS,
};

static bool m_own_integ(struct ed *e, const struct hit *t, u64 arg)
{
	return m_own(e, t, 0) && SI(t->val)[0x21] & 0x80;
}

/* The own row of a folder that was removed */
static bool m_own_gone(struct ed *e, const struct hit *t, u64 arg)
{
	return m_own(e, t, 0) && refs_le32(SI(t->val) + 0x24) == 1;
}

static int own_edit(struct ed *e, enum own what)
{
	static const match_t match[O_ROWS + 1] = {
		[O_FNUM] = m_counter, [O_FNUM_FWD] = m_own_gone,
		[O_NOINTEG] = m_own_integ,
		[O_KEPT] = m_own_gone, [O_DOT] = m_own,
	};
	struct path p;
	struct hit t, a;
	u64 id;
	bool first = what == O_FNUM || what == O_DOT;
	int ret = dir_find(e, &p, first ? 0x600 : 0x701,
			   match[what] ? match[what] : m_own, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	id = refs_le64(top(&p) + 0x18);
	switch (what) {
	case O_SI:
		add32(SI(t.val) + 0x28, 0x1000);
		break;
	case O_PARENT:
		if (attr(t.val, 0x38, &a))
			add32(a.val + 0x0C, 0x1000);
		break;
	case O_BODY90:
		if (attr(t.val, 0x90, &a))
			a.val[0x18] ^= 1;
		break;
	case O_ORDER:
		swap_entries(t.val + 0xA8, 0);
		break;
	case O_ATTR:
		if (attr(t.val, 0x90, &a))
			rb_put32(a.key + 8, 0xA0);
		break;
	case O_SPLIT:
		if (attr(t.val, 0x90, &a))
			add32(a.key, 8);
		break;
	case O_FNUM:
	case O_FNUM_FWD:
		rb_put64(SI(t.val) + 0x68, 1);
		break;
	case O_INTEG:
	case O_NOINTEG:
		SI(t.val)[0x21] ^= 0x80;
		break;
	case O_REMOVED:
		rb_put32(SI(t.val) + 0x24, 1);
		break;
	case O_FLAGS:
		rb_put32(SI(t.val) + 0x24, 2);
		break;
	case O_KEPT:
		rb_put32(SI(t.val) + 0x24, 0);
		break;
	case O_DOT:
		if (attr(t.val, 0x38, &a))
			a.val[0x5E] = 'x';
		break;
	case O_ROWS:
		rb_put64(t.val + 0x20, 1);
		break;
	}
	ret = seal(e, &p);
	if (ret || (what != O_FNUM && what != O_FNUM_FWD) || e->minor == 1)
		return ret;
	ret = obj_row(e, &p, id, &t);
	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put64(t.val + 0x28, 1);
	return seal(e, &p);
}

static int f_rows_dirrec(struct ed *e)
{
	return own_edit(e, O_ROWS);
}

static int f_dirrec_si(struct ed *e)
{
	return own_edit(e, O_SI);
}

static int f_dirrec_parent(struct ed *e)
{
	return own_edit(e, O_PARENT);
}

static int f_dirrec_90(struct ed *e)
{
	return own_edit(e, O_BODY90);
}

static int f_order_attr(struct ed *e)
{
	return own_edit(e, O_ORDER);
}

static int f_attr(struct ed *e)
{
	return own_edit(e, O_ATTR);
}

static int f_split(struct ed *e)
{
	return own_edit(e, O_SPLIT);
}

static int f_fnum(struct ed *e)
{
	return own_edit(e, O_FNUM);
}

static int f_fnum_fwd(struct ed *e)
{
	return own_edit(e, O_FNUM_FWD);
}

static int f_integ_dir(struct ed *e)
{
	return own_edit(e, O_INTEG);
}

static int f_nointeg_dir(struct ed *e)
{
	return own_edit(e, O_NOINTEG);
}

static int f_removed(struct ed *e)
{
	return own_edit(e, O_REMOVED);
}

static int f_siflag_dir(struct ed *e)
{
	return own_edit(e, O_FLAGS);
}

static int f_unmarked(struct ed *e)
{
	return own_edit(e, O_KEPT);
}

static int f_dot(struct ed *e)
{
	return own_edit(e, O_DOT);
}

/* The first forwarding row (F-V1X-053): its form, where it leads, its key */
static bool m_forward(struct ed *e, const struct hit *t, u64 arg)
{
	return is_row(t, 0x20, 0x8000) && refs_le64(t->val) == 1;
}

/* The same of a folder that was removed */
static bool m_forward_gone(struct ed *e, const struct hit *t, u64 arg)
{
	struct hit own;

	if (!m_forward(e, t, 0) || t->i != 1)
		return false;
	row_at(t->h, 0, &own);
	return m_own_gone(e, &own, 0);
}

enum fwd { F_FORM, F_WHERE, F_KEY, F_OTHER, F_GONE };

static int forward_edit(struct ed *e, enum fwd what)
{
	struct path p;
	struct hit t;
	int ret = dir_find(e, &p, 0x600,
			   what == F_GONE ? m_forward_gone : m_forward, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	switch (what) {
	case F_FORM:
		rb_put32(t.val + 0x10, 1);
		break;
	case F_WHERE:
		memcpy(t.val + 8, t.key + 8, 8);
		break;
	case F_OTHER:
		rb_put64(t.key + 8, refs_le64(t.key + 8) + 0x1000);
		break;
	case F_KEY:
	case F_GONE:
		rb_put64(t.key + 16, refs_le64(t.key + 16) + 0x1000);
		break;
	}
	return seal(e, &p);
}

static int f_fwd_form(struct ed *e)
{
	return forward_edit(e, F_FORM);
}

static int f_fwd_where(struct ed *e)
{
	return forward_edit(e, F_WHERE);
}

static int f_fwd_key(struct ed *e)
{
	return forward_edit(e, F_KEY);
}

static int f_fwd_other(struct ed *e)
{
	return forward_edit(e, F_OTHER);
}

static int f_fwd_gone(struct ed *e)
{
	return forward_edit(e, F_GONE);
}

/* A file that was moved here: its ID names another folder */
static bool m_moved(struct ed *e, const struct hit *t, u64 dir)
{
	return is_row(t, 0x30, 1) && refs_le64(SI(t->val) + 0x28) == dir;
}

static bool m_moved_id(struct ed *e, const struct hit *t, u64 arg)
{
	return named_id(t) && t->i && t->i + 1 < nrows(t->h) &&
	       refs_le64(t->key + 8) == 0x600;
}

/* The first folder of a moved file, gone: its ID names the object below */
static int f_first_gone(struct ed *e)
{
	struct path p;
	struct hit t, f;
	int ret = dir_find(e, &p, 0x701, m_moved_id, 0, &t);

	if (!ret && tree_find(e, &p, m_moved, 0x600, &f))
		ret = N_A;
	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put64(t.key + 8, 0x700);
	rb_put64(SI(f.val) + 0x28, 0x700);
	return seal(e, &p);
}

/* The first subdirectory's row: to nowhere, to its own directory, attributes */
enum ref { D_DANGLE, D_LOOP, D_ATTR, D_READONLY, D_TAG };

static int ref_edit(struct ed *e, enum ref what)
{
	struct path p;
	struct hit t;
	int ret = dir_find(e, &p, what == D_LOOP ? 0x701 : 0x600, m_dirref, 0,
			   &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	switch (what) {
	case D_DANGLE:
		rb_put64(t.val, 0x7FFFFF00);
		break;
	case D_LOOP:
		memcpy(t.val, top(&p) + 0x18, 8);
		break;
	case D_ATTR:
		rb_put32(t.val + 0x40, 0);
		break;
	case D_READONLY:
		t.val[0x40] ^= 1;
		break;
	case D_TAG:
		t.val[0x44] ^= 1;
		break;
	}
	return seal(e, &p);
}

static int f_dangle(struct ed *e)
{
	return ref_edit(e, D_DANGLE);
}

static int f_dirname(struct ed *e)
{
	return ref_edit(e, D_LOOP);
}

static int f_dirref(struct ed *e)
{
	return ref_edit(e, D_ATTR);
}

static int f_dirattr(struct ed *e)
{
	return ref_edit(e, D_READONLY);
}

static int f_dirtag(struct ed *e)
{
	return ref_edit(e, D_TAG);
}

/* A folder with rows and without a name, marked as removed */
static int f_removed_rows(struct ed *e)
{
	struct path p;
	struct hit t;
	u64 id = 0;
	int ret = dir_find(e, &p, 0x600, m_dirref, 0, &t);

	if (!ret)
		id = refs_le64(t.val);
	path_free(&p);
	if (!ret)
		ret = f_dangle(e);
	if (ret)
		return ret;
	ret = open_object(e, &p, id);
	if (!ret)
		ret = tree_find(e, &p, m_own, 0, &t);
	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put32(SI(t.val) + 0x24, 1);
	return seal(e, &p);
}

static int f_idrow(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = dir_find(e, &p, 0x600, m_id, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put16(t.val + 0x0C, refs_le16(t.val + 0x0C) ^ 1);
	return seal(e, &p);
}

static int f_idrow_none(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = dir_find(e, &p, 0x600, m_lastid, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	rb_put64(t.key + 16, refs_le64(t.key + 16) + 0x1000);
	return seal(e, &p);
}

/* ---- faults in the other tables ---- */

static int f_al_row(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = find_global(e, &p, ROOT_0C, m_covers, e->nblocks - 1, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	add32(t.val + 0x14, 1);
	return seal(e, &p);
}

static int f_al_row0e(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = find_global(e, &p, ROOT_0E, m_any, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	add32(t.val + 8, 0x1000);
	add32(t.val + 0x14, 1);
	return seal(e, &p);
}

/* The row of table 0x0D in which the cluster of @block is free */
static bool m_free_at(struct ed *e, const struct hit *t, u64 block)
{
	return m_covers(e, t, block) &&
	       !rbit(t, (block - refs_le64(t->val)) / 4);
}

/* A run of table 0x0C whose last four blocks are free and can go */
static bool m_run(struct ed *e, const struct hit *t, u64 arg)
{
	u32 bits = refs_le32(t->val + 0x14), i;

	if (!refs_le64(t->val) || bits < 8 || !((bits - 4) % 64))
		return false;
	for (i = bits - 4; i < bits; i++)
		if (rbit(t, i))
			return false;
	return true;
}

/*
 * The reserve one cluster short (one more is right: Windows' format adds
 * single clusters, F-WR-088), or format's last cluster in no run
 */
static int run_edit(struct ed *e, bool last)
{
	struct path p, q;
	struct hit t, c;
	u64 b = e->nblocks - 8;
	bool on = false;
	int ret = last ? find_global(e, &p, ROOT_0C, m_covers, e->nblocks - 1,
				     &t) :
			 find_global(e, &p, ROOT_0C, m_run, 0, &t);

	if (!ret && last && refs_le64(t.val) != e->nblocks - 4)
		ret = N_A;
	if (!ret && !last) {
		b = refs_le64(t.val) + refs_le64(t.val + 8) - 4;
		on = rbit(&t, refs_le32(t.val + 0x14) - 5);
	}
	if (!ret && last) {
		ret = find_global(e, &q, ROOT_0D, m_free_at, b, &c);
		path_free(&q);
	}
	if (ret) {
		path_free(&p);
		return ret;
	}
	if (last) {
		rb_put64(t.val, b);
		rb_put64(t.key, b);
	} else {
		add32(t.val + 8, -4);
		add32(t.val + 0x14, -4);
		if (t.key != t.val)
			add32(t.key + 8, -4);
	}
	ret = seal(e, &p);
	/* the cluster is the run's or free, and the words follow the bits */
	if (!ret)
		ret = al_set(e, ROOT_0D, b, last);
	if (!ret && !last)
		ret = al_set(e, ROOT_0C, b - 1, on);
	return ret;
}

static int f_reserve(struct ed *e)
{
	return run_edit(e, false);
}

static int f_no_run(struct ed *e)
{
	return run_edit(e, true);
}

static int f_al_words(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = find_global(e, &p, ROOT_0D, m_any, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	add32(t.val + 0x1C, 1);
	return seal(e, &p);
}

/* A bit of 0x0E without a row of 0x0D, or the other way round */
static int f_al_0e(struct ed *e)
{
	u64 b = 0;
	int ret = al_find(e, ROOT_0E, m_free, &b);

	return ret < 0 ? ret : al_set(e, ROOT_0E, b, !ret);
}

static int f_al_0c(struct ed *e)
{
	u64 b;
	int ret = al_find(e, ROOT_0C, m_free4, &b);

	return ret ? ret : al_set(e, ROOT_0D, b, false);
}

static int f_al_fixed(struct ed *e)
{
	return al_set(e, ROOT_0C, REFS_V1X_SUPB_BLOCK, false);
}

/* The page of the root directory marked free */
static int f_al_page(struct ed *e)
{
	struct path p;
	u64 block = 0;
	int ret = open_object(e, &p, 0x600);

	if (!ret)
		block = p.lv[p.n - 1].block;
	path_free(&p);
	if (!ret)
		ret = al_set(e, ROOT_0C, block, false);
	/* in no run (F-V1X-051): the bit of its cluster */
	return ret == N_A ? al_set(e, ROOT_0D, block, false) : ret;
}

/* The page of table 0x0E: marked free, or @move to a cluster of no run */
static int al_root_page(struct ed *e, bool move)
{
	u64 block = 0, to = 0;
	struct path p;
	int ret = open_global(e, &p, ROOT_0E);

	if (!ret)
		block = p.lv[p.n - 1].block;
	path_free(&p);
	if (!ret)
		ret = al_set(e, ROOT_0C, block, false);
	if (ret || !move)
		return ret;
	ret = al_find(e, ROOT_0D, m_free, &to);
	if (!ret)
		ret = al_set(e, ROOT_0D, to, true);
	if (!ret) {
		ret = open_global(e, &p, ROOT_0E);
		if (ret) {
			path_free(&p);
			return ret;
		}
		rb_put64(top(&p), to);
		rb_put64(p.lv[0].pg + p.lv[0].ref, to);
		p.lv[1].block = to;
		ret = seal(e, &p);
	}
	return ret;
}

static int f_al_page_0c(struct ed *e)
{
	return al_root_page(e, false);
}

static int f_al_run(struct ed *e)
{
	return al_root_page(e, true);
}

static int f_al_data(struct ed *e)
{
	struct path p;
	struct hit t;
	u64 block = 0;
	int ret = file(e, &p, W_PLAIN, &t);

	if (!ret)
		block = refs_le64(ext(stream(t.val)) + 0x10);
	path_free(&p);
	return ret ? ret : al_set(e, ROOT_0D, block, false);
}

static int f_leak(struct ed *e)
{
	u64 b;
	int ret = al_find(e, ROOT_0D, m_free, &b);

	return ret ? ret : al_set(e, ROOT_0D, b, true);
}

static int f_leak_block(struct ed *e)
{
	u64 b;
	int ret = al_find(e, ROOT_0C, m_free_block, &b);

	return ret ? ret : al_set(e, ROOT_0C, b, true);
}

enum obj { J_WORDS, J_LEN11, J_NEXT, J_ID };

static int obj_edit(struct ed *e, u64 id, enum obj what)
{
	bool pure11 = e->minor == 1 && !e->flags;
	struct path p;
	struct hit t;
	int ret;

	if (what == J_LEN11 ? !pure11 : what != J_ID && e->minor != 2)
		return N_A;
	ret = obj_row(e, &p, id, &t);
	if (ret) {
		path_free(&p);
		return ret;
	}
	switch (what) {
	case J_WORDS:
		rb_put32(t.val + 0x20, 7);
		break;
	case J_LEN11:
		add32(t.row + 0x0C, -8);
		break;
	case J_NEXT:
		add32(t.val + 0x28, 1);
		break;
	case J_ID:
		add32(t.key + 8, 1);
		break;
	}
	return seal(e, &p);
}

static int f_obj_value(struct ed *e)
{
	return obj_edit(e, 0x600, J_WORDS);
}

static int f_obj_value11(struct ed *e)
{
	return obj_edit(e, 0x600, J_LEN11);
}

static int f_obj_next(struct ed *e)
{
	return obj_edit(e, 0x600, J_NEXT);
}

static int f_obj_sys(struct ed *e)
{
	return obj_edit(e, 0x520, J_ID);
}

static int f_schemas(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = find_global(e, &p, ROOT_SCHEMA, m_any, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	add32(t.key, 1);
	return seal(e, &p);
}

static bool m_upcase(struct ed *e, const struct hit *t, u64 arg)
{
	return t->klen == 8 && refs_le64(t->key) == 0x530;
}

/* The upcase stream of object 0x500: its row, or its data */
static int upcase_edit(struct ed *e, bool data)
{
	struct path p;
	struct hit t;
	u64 block;
	int ret = open_object(e, &p, 0x500);

	if (!ret)
		ret = tree_find(e, &p, m_upcase, 0, &t);
	if (ret) {
		path_free(&p);
		return ret;
	}
	if (data) {
		block = refs_le64(ext(t.val) + 0x10);
		path_free(&p);
		return edit_block(e, block, 0x100, 0x5A5A5A5A, 0);
	}
	add32(t.key, 1);
	return seal(e, &p);
}

static int f_voltab(struct ed *e)
{
	return upcase_edit(e, false);
}

static int f_upcase(struct ed *e)
{
	return upcase_edit(e, true);
}

/* The last parent-child row leads to another child */
static bool m_last(struct ed *e, const struct hit *t, u64 arg)
{
	return t->i + 1 == nrows(t->h);
}

static int f_pc(struct ed *e)
{
	struct path p;
	struct hit t;
	int ret = find_global(e, &p, ROOT_PARENT, m_last, 0, &t);

	if (ret) {
		path_free(&p);
		return ret;
	}
	add32(t.key + 0x18, 0x1000);
	add32(t.val + 0x18, 0x1000);
	return seal(e, &p);
}

static int f_pc11(struct ed *e)
{
	u8 row[32] = { 0 };
	struct path p;
	u8 *h;
	int ret = open_global(e, &p, ROOT_PARENT);

	if (ret || e->minor != 1 || e->flags) {
		path_free(&p);
		return ret ? ret : N_A;
	}
	rb_put64(row + 8, 0x600);
	rb_put64(row + 0x18, 0x701);
	h = top(&p) + p.lv[p.n - 1].node;
	if (h[0x0C] || !append(h, row, 32, row, 32, 0)) {
		path_free(&p);
		return N_A;
	}
	add32(top(&p) + 0x30 + 0x20, 1);
	return seal(e, &p);
}

/*
 * The parent-child row of @child leads to a folder that is gone, the last ID
 * in the table and so the last row: 0, or N_A
 */
#define GONE_ID		0x10000U

static bool m_child(struct ed *e, const struct hit *t, u64 child)
{
	return refs_le64(t->key + 0x18) == child;
}

static int pc_gone(struct ed *e, u64 child)
{
	struct path p;
	struct hit t, n;
	int ret = find_global(e, &p, ROOT_PARENT, m_child, child, &t);
	u32 i;

	if (ret) {
		path_free(&p);
		return ret;
	}
	for (i = t.i + 1; i < nrows(t.h); i++) {
		row_at(t.h, i, &n);
		memcpy(t.key, n.key, 32);
		memcpy(t.val, n.val, 32);
		t = n;
	}
	memset(t.key, 0, 32);
	rb_put64(t.key + 8, GONE_ID);
	rb_put64(t.key + 0x18, child);
	memcpy(t.val, t.key, 32);
	return seal(e, &p);
}

/*
 * The folder above a kept one is gone too (F-V1X-053): the 0x38 attribute and
 * on 1.2 the parent-child row still name it. @kept: with its mark.
 */
static int upper_gone(struct ed *e, bool kept)
{
	struct path p;
	struct hit t, a;
	u64 id;
	int ret = dir_find(e, &p, 0x701, m_own_gone, 0, &t);

	if (!ret && !attr(t.val, 0x38, &a))
		ret = N_A;
	if (ret) {
		path_free(&p);
		return ret;
	}
	id = refs_le64(top(&p) + 0x18);
	rb_put64(a.val + 0x0C, GONE_ID);
	if (!kept)
		rb_put32(SI(t.val) + 0x24, 0);
	ret = seal(e, &p);
	return ret || e->minor == 1 ? ret : pc_gone(e, id);
}

static int f_upper_gone(struct ed *e)
{
	return upper_gone(e, false);
}

/* A folder with a name, its parent-child row under a folder that is gone */
static int f_pc_gone(struct ed *e)
{
	return e->minor == 1 ? N_A : pc_gone(e, 0x701);
}

#define I REFS_STRICT_INFO
#define W REFS_STRICT_WARN
#define E REFS_STRICT_ERR

/* One fault per rule; @also: what follows from it, as "check/fact " */
static const struct fault {
	const char *name;
	int (*plant)(struct ed *e);
	enum refs_strict_sev sev;
	const char *check;
	const char *fact;
	const char *text;
	const char *also;
} faults[] = {
	{ "boot sector flags of a mixed volume", f_vbr_mixed, I, "S12", "F-V1X-040",
	  "newer Windows", "" },
	{ "boot sector flags", f_vbr_flags, W, "S12", "F-V1X-040", "boot sector flags", "" },
	{ "superblock copy damaged", f_sb_bad, E, "S1", "F-V1X-007", "not valid", "" },
	{ "superblock words", f_sb_form, E, "S1", "F-V1X-007", "layout", "" },
	{ "superblock copies differ", f_sb_differ, E, "S1", "F-V1X-031", "differs", "" },
	/* a cut leaves this too (spec 057 FR-007) */
	{ "older checkpoint damaged", f_ck_bad, W, "S1", "F-V1X-009", "not valid", "" },
	{ "checkpoint words", f_ck_form, E, "S1", "F-V1X-009", "layout", "" },
	{ "checkpoint version", f_ck_version, E, "S12", "F-V1X-040", "says version", "" },
	{ "one-sided payload", f_payload, E, "S10", "F-V1X-028",
	  "payload offset", "S10/F-V1X-048 " },
	{ "checkpoint clocks", f_slots, W, "S10", "F-V1X-048", "consecutive", "" },
	{ "page clock", f_clock, W, "S3", "F-V1X-005", "clock above", "" },
	{ "page unreadable", f_read, E, "S1", "F-V1X-004", "cannot be read", "" },
	{ "page reference form", f_ref, E, "S1", "F-V1X-006", "1.x form", "" },
	{ "page outside the volume", f_range_page, E, "S1", "F-V1X-004", "outside", "" },
	{ "page CRC", f_crc, E, "S1", "F-V1X-006", "does not match", "" },
	{ "page names another block", f_hdr_block, E, "S1", "F-V1X-005", "names itself", "" },
	{ "page reached twice", f_twice, E, "S1", "F-V1X-044", "reached twice", "" },
	{ "page header words", f_hdr, E, "X1", "F-V1X-005", "header words", "" },
	{ "page +0x18", f_owner, E, "X1", "F-V1X-045", "carries table", "" },
	{ "index root words", f_iroot, E, "X2", "F-V1X-049", "+0x14 0x1", "" },
	{ "index root size", f_iroot_size, E, "X2", "F-V1X-049", "schema", "" },
	{ "0x30 of a page below", f_pgroot, E, "X2", "F-BTREE-014", "at +0x30", "" },
	{ "pages below", f_below, E, "X2", "F-V1X-049", "pages below", "" },
	{ "page of a file with another folder's ID", f_page_unmoved, E, "X1", "F-V1X-045",
	  "carries table 0x701", "" },
	{ "page of a moved file with the ID of no folder", f_page_none, E, "X1",
	  "F-V1X-045", "carries table 0x520", "" },
	{ "row count of a global table", f_rows_global, E, "X2", "F-V1X-045", "rows stored", "" },
	{ "row count of table 0x2, too high", f_rows_obj_high, E, "X2", "F-V1X-045",
	  "rows stored", "" },
	{ "row count of table 0x2, too low", f_rows_obj_low, W, "X2", "F-V1X-045",
	  "rows stored", "" },
	{ "row count of a directory", f_rows_dir, E, "X2", "F-V1X-045", "rows stored", "" },
	{ "leaf without rows", f_empty, W, "X2", "F-V1X-044", "without rows", "" },
	{ "row count of a folder's record", f_rows_dirrec, W, "X2", "F-V1X-045",
	  "Windows keeps 0", "" },
	{ "key index end of a page", f_kidx, E, "X2", "F-V1X-051", "the root page ends", "" },
	{ "key index end of a record", f_rec_kidx, E, "X2", "F-V1X-051",
	  "the record ends", "" },
	{ "key index end of a second root", f_r2_kidx, E, "X2", "F-V1X-051",
	  "the second root ends", "" },
	{ "words of a page's second root", f_r2_root, E, "X12", "F-V1X-051",
	  "second root", "" },
	{ "words of a record's second root", f_rec2, E, "X12", "F-V1X-051",
	  "second root", "" },
	{ "second-root row", f_r2_row, E, "X12", "F-V1X-051", "one cluster of 4", "" },
	{ "second-root row word", f_r2_bits, E, "X12", "F-V1X-051", "longest run", "" },
	{ "second-root row count", f_r2_count, E, "X12", "F-V1X-051", "rows stored", "" },
	{ "row count of a record's second root", f_rec2_count, E, "X12",
	  "F-V1X-051", "in a record without pages", "" },
	{ "right row count of a record's second root", f_rec2_exact, W, "X12",
	  "F-V1X-051", "in a record without pages", "" },
	{ "blocks of a second root", f_r2_blocks, E, "X12", "F-V1X-051", "counts", "" },
	{ "clear bits of a second root", f_r2_clear, E, "X12", "F-V1X-051", "counts", "" },
	{ "page free in the second root", f_r2_page, E, "X12", "F-V1X-051",
	  "but free in its", "" },
	{ "page of a second root free there", f_r2_leaf, E, "X12", "F-V1X-051",
	  "but free in its", "" },
	{ "set bit without a page", f_r2_stale, E, "X12", "F-V1X-051", "no page of it", "" },
	{ "page outside the table's clusters", f_r2_elsewhere, E, "X12",
	  "F-V1X-051", "in no cluster", "" },
	{ "cluster in two second roots", f_r2_twice, E, "X12", "F-V1X-051",
	  "two tables", "" },
	{ "file data in a table's cluster", f_r2_extent, E, "S7", "F-V1X-051",
	  "two owners: a second root an extent", "" },
	{ "index header", f_ihdr, E, "X3", "F-V1X-011", "index header", "" },
	{ "node flags", f_nodefl, E, "X3", "F-V1X-045", "node flags", "" },
	{ "free bytes", f_free, E, "X3", "F-BTREE-028", "free bytes", "" },
	{ "row named twice", f_row, E, "X3", "F-V1X-034", "named twice", "" },
	{ "dead row without its flag", f_dead, E, "X3", "F-V1X-034", "not marked dead", "" },
	{ "row of an odd length", f_odd, I, "X3", "F-V1X-034", "multiple of 8", "" },
	{ "row flags", f_rowflag, E, "X4", "F-V1X-012", "flags 0x10", "" },
	{ "flag of the last inner row", f_inner_flag, E, "X4", "F-V1X-012", "inner row", "" },
	{ "row order", f_order, E, "X5", "F-V1X-043", "not above", "" },
	{ "attribute order", f_order_attr, E, "X5", "F-BTREE-070", "not above", "" },
	{ "descriptor order", f_order_sd, E, "X5", "F-V1X-054", "not above", "" },
	{ "separator", f_bounds, E, "X5", "F-BTREE-056", "separator", "" },
	{ "allocator separator below its page", f_sep_low, E, "X5", "F-V1X-061",
	  "last block", "" },
	{ "allocator separator in the next page", f_sep_right, E, "X5", "F-V1X-061",
	  "first block", "" },
	{ "second word of an allocator separator", f_sep_word, E, "X5",
	  "F-V1X-061", "second word", "" },
	{ "names that differ in case", f_samename, W, "X5", "F-V1X-057", "case", "" },
	{ "name behind a made-up separator", f_hidden, I, "X5", "F-V1X-057",
	  "1 names Server 2012", "" },
	{ "upcase table damaged", f_upcase, E, "S1", "F-V1X-042", "upcase", "S1/F-V1X-020 " },
	{ "allocator row", f_al_row, E, "S6", "F-WR-092", "bits of", "" },
	{ "row of table 0x0E", f_al_row0e, E, "S6", "F-WR-092",
	  "2^12 blocks", "S7/F-V1X-044 " },
	{ "reserve of table 0x0C", f_reserve, E, "S7", "F-WR-088", "a reserve of", "" },
	{ "last cluster in no run", f_no_run, E, "S7", "F-WR-088", "in no run", ALL },
	{ "allocator word", f_al_words, E, "S6", "F-WR-092", "longest run", "" },
	{ "0x0E bit against the rows", f_al_0e, E, "S7", "F-V1X-044", "table 0xe", "" },
	{ "cluster of a run free", f_al_0c, E, "S7", "F-V1X-044", "in a run", "" },
	{ "superblock marked free", f_al_fixed, E, "S7", "F-WR-092", "marked free", "" },
	{ "used page marked free", f_al_page, E, "S7", "F-V1X-044",
	  "free in table 0xd", "S7/F-V1X-051 " },
	{ "cluster of a second root free", f_al_page, E, "S7", "F-V1X-051",
	  "second root and free", "S7/F-V1X-044 " },
	{ "allocator page marked free", f_al_page_0c, E, "S7", "F-V1X-044",
	  "free in table 0xc", "" },
	{ "allocator page in no run", f_al_run, E, "S7", "F-V1X-051", "in no run", "" },
	{ "file data marked free", f_al_data, E, "S7", "F-WR-091", "file data", "" },
	{ "cluster marked in use", f_leak, W, "S8", "F-V1X-051", "clusters are marked", "" },
	{ "block marked in use", f_leak_block, E, "S8", "F-V1X-051", "blocks are marked", "" },
	{ "two files in one cluster", f_overlap, E, "S1", "F-V1X-016",
	  "two extents", "S7/F-V1X-051 S8/F-V1X-051 " },
	{ "words of an object value", f_obj_value, E, "X6", "F-V1X-047", "value words", "" },
	{ "length of an object value on 1.1", f_obj_value11, E, "X6", "F-V1X-025",
	  "a value of", "" },
	{ "object value against the record", f_obj_next, E, "S13", "F-V1X-047",
	  "next file number", "" },
	{ "system object", f_obj_sys, E, "X6", "F-V1X-013", "none of 1.x", "" },
	{ "schema missing", f_schemas, E, "X6", "F-V1X-013", "schemas", "" },
	{ "upcase row missing", f_voltab, E, "X6", "F-V1X-042",
	  "no usable upcase row", "S1/F-V1X-042 S8/F-V1X-051 X4/F-V1X-012 " },
	{ "parent-child row under a folder that is gone", f_pc_gone, E, "X7",
	  "F-V1X-047", "the directory lies in", "" },
	{ "parent-child row", f_pc, E, "X7", "F-V1X-047", "parent-child row", "" },
	{ "parent-child row on 1.1", f_pc11, E, "X7", "F-V1X-025", "on a 1.1 volume", "" },
	{ "record length", f_rec, E, "X8", "F-V1X-046", "a record of", "" },
	{ "directory record", f_dirrec_si, E, "X8", "F-V1X-050", "its record names", "" },
	{ "parent in the 0x38 attribute", f_dirrec_parent, E, "X8", "F-V1X-050",
	  "names the parent", "" },
	{ "0x90 attribute", f_dirrec_90, E, "X8", "F-V1X-050", "0x90 attribute", "" },
	{ "unknown attribute", f_attr, E, "X8", "F-V1X-017", "attribute 0xa0", "X8/F-V1X-050 " },
	{ "named stream on 1.1", f_attr11, E, "X8", "F-V1X-025", "named stream", "" },
	{ "attribute length", f_split, E, "X8", "F-STRM-007", "ends at", "X8/F-V1X-045 " },
	{ "part of an attribute", f_part, E, "X8", "F-V1X-045", "fit a row", "" },
	{ "reparse attribute", f_reparse, E, "X8", "F-V1X-037", "reparse", "" },
	{ "reparse tag in the record", f_tag, E, "X8", "F-V1X-056", "its record says", "" },
	{ "reparse tag in a reference", f_dirtag, E, "X8", "F-V1X-056",
	  "in the row of its name", "" },
	{ "flags of a file", f_siflag, E, "X8", "F-V1X-037", "the flags of", "" },
	{ "flags of a folder", f_siflag_dir, E, "X8", "F-V1X-037",
	  "the flags of", "S5/F-V1X-053 " },
	{ "0xF0 of the change journal", f_journal_form, E, "X8", "F-V1X-054",
	  "attribute 0xF0", "" },
	{ "maximum of the change journal", f_journal_max, E, "X8", "F-V1X-054",
	  "a maximum of", "" },
	{ "size of the change journal", f_journal_size, E, "X8", "F-V1X-054",
	  "the change journal has attributes", "" },
	{ "USN of the change journal", f_journal_usn, E, "X8", "F-V1X-054",
	  "of its own", "" },
	{ "row type of a directory", f_dirkey, E, "X9", "F-V1X-015",
	  "sub-type 0x3", "S8/F-V1X-051 X9/F-V1X-057 " },
	{ "attributes of a directory reference", f_dirref, E, "X9", "F-V1X-046",
	  "the reference to", "" },
	{ "read-only bit of a folder", f_dirattr, E, "X9", "F-V1X-055",
	  "in the row of its name", "" },
	{ "name in an ID row", f_idrow, E, "X9", "F-WR-091", "another name", "" },
	{ "ID row of no file", f_idrow_none, W, "X9", "F-V1X-057",
	  "leads to no file", "X9/F-WR-091 " },
	{ "form of a forwarding row", f_fwd_form, E, "X9", "F-V1X-053", "is not 1", "" },
	{ "forwarding row to another folder", f_fwd_where, E, "X9", "F-V1X-053",
	  "the file lies in", "" },
	{ "moved file without a forwarding row", f_fwd_key, E, "X9", "F-V1X-053",
	  "has no forwarding row", "S13/F-V1X-062 " },
	{ "forwarding row of no file", f_fwd_key, E, "X9", "F-V1X-053",
	  "no such file", "S13/F-V1X-062 " },
	{ "forwarding row of another folder's file", f_fwd_other, E, "X9",
	  "F-V1X-053", "names another folder", "" },
	{ "first folder gone", f_first_gone, E, "X9", "F-V1X-053", "is gone", "" },
	{ "folder without a name", f_unmarked, E, "S5", "F-V1X-053",
	  "not marked removed", "" },
	{ "folder without a name, nor the one above it", f_upper_gone, E, "S5",
	  "F-V1X-053", "names the parent 0x10000, which is gone", "" },
	{ "removed folder without a use", f_fwd_gone, E, "S5", "F-V1X-053",
	  "forwards to no file", "X9/F-V1X-053 S13/F-V1X-062 " },
	{ "removed folder with rows", f_removed_rows, E, "S5", "F-V1X-053",
	  "named rows", "S5/F-V1X-015 " },
	{ "removed folder with a name", f_removed, E, "S5", "F-V1X-053",
	  "and has a name", "" },
	{ "link count", f_links, E, "S5", "F-WR-091", "link count", "" },
	{ "directory in itself", f_dirname, E, "S5", "F-WR-091",
	  "leads back", "X7/F-V1X-047 X8/F-V1X-050 S5/F-V1X-053 X9/F-V1X-055 " },
	{ "name of no object", f_dangle, E, "S5", "F-V1X-015",
	  "is no directory", "S5/F-V1X-053 X7/F-V1X-047 X8/F-V1X-050 " },
	{ "size against data", f_size, E, "S4", "F-V1X-046", "size", "" },
	{ "allocated size", f_allocsz, E, "S4", "F-V1X-046",
	  "for a size of", "S4/F-WR-091 S4/F-V1X-037 " },
	{ "allocated size in the record", f_sialloc, W, "S4", "F-V1X-037", "in the record", "" },
	{ "valid data length", f_vdl, E, "S4", "F-WR-092", "valid data length", "" },
	{ "extents against the allocated bytes", f_extsz, E, "S4", "F-WR-091", "extents map", "" },
	{ "allocated size of a sparse file", f_spalloc, W, "S4", "F-V1X-052",
	  "in the record", "" },
	{ "sparse flag", f_sparse, E, "S4", "F-V1X-052", "stream flags", "" },
	{ "allocated bytes of a plain file", f_oldalloc, W, "S4", "F-V1X-052",
	  "not sparse", "" },
	{ "cleared sparse flag on 1.1", f_cleared11, W, "S4", "F-V1X-052",
	  "not sparse", "" },
	{ "first word of the stream summary", f_streamfl, E, "X10", "F-V1X-052",
	  "summary starts", "" },
	{ "extent words", f_extent, E, "X10", "F-V1X-016", "checksum words", "" },
	{ "extent outside the volume", f_range_ext, E, "S1", "F-V1X-004",
	  "outside", "S4/F-WR-091 " },
	{ "data checksum", f_datacrc, E, "S1", "F-V1X-020", "its checksum", "" },
	{ "data checksum, not enforced", f_datacrc_off, W, "S1", "F-V1X-038", "its checksum", "" },
	{ "integrity attribute", f_integ, E, "X10", "F-V1X-052", "checksums off", "" },
	{ "integrity of a folder", f_integ_dir, E, "X10", "F-V1X-052",
	  "in its root page", "X9/F-V1X-055 " },
	{ "folder with checksums and no attribute", f_nointeg_dir, W, "X10",
	  "F-V1X-052", "in its root page", "X9/F-V1X-055 " },
	{ "name of the root directory", f_dot, E, "X8", "F-V1X-050",
	  "not itself", "" },
	{ "two leaves of a stream table", f_leaves, W, "X10", "F-V1X-045", "leaves", "" },
	{ "security reference", f_sdref, E, "X11", "F-V1X-046", "no descriptor", "" },
	{ "descriptor key", f_sdkey, E, "X11", "F-V1X-054", "has the key", "" },
	{ "descriptor hash", f_sdhash, E, "X11", "F-V1X-054", "has the hash", "" },
	{ "next file number", f_fnum, E, "S13", "F-V1X-062", "0x20 row", "S13/F-V1X-046 " },
	{ "next file number and a forwarding row", f_fnum_fwd, E, "S13",
	  "F-V1X-062", "0x20 row", "S13/F-V1X-046 " },
	{ "file ID used twice", f_fnumdup, E, "S13", "F-V1X-019",
	  "two files", "X9/F-V1X-057 X9/F-WR-091 " },
	{ "more clusters than a volume has", f_limit, E, "S1", "F-V1X-034", "in all", ALL },
};

#undef I
#undef W
#undef E

/* ---- running the checker ---- */

static int run(struct ed *e, struct refs_strict_report *r)
{
	struct refs_volume *vol;
	int ret;

	memset(r, 0, sizeof(*r));
	ret = refs_volume_open(&e->dev, NULL, &vol);
	if (ret)
		return ret;
	ret = refs_strict_supported(vol) ? refs_strict_run(vol, r) :
					   -EOPNOTSUPP;
	refs_volume_close(vol);
	return ret;
}

static void show(const struct refs_strict_report *r)
{
	static const char *const sev[3] = { "info", "warning", "error" };
	u32 i;

	for (i = 0; i < r->n && i < 30; i++)
		printf("        #   %-7s %-3s %-11s %s\n", sev[r->f[i].sev],
		       r->f[i].check, r->f[i].fact, r->f[i].text);
}

/* The totals must be those of the list, whatever is on the volume */
static bool sane(const struct refs_strict_report *r)
{
	u32 i, n[3] = { 0 };

	for (i = 0; i < r->n; i++)
		n[r->f[i].sev]++;
	return n[REFS_STRICT_ERR] == r->errors &&
	       n[REFS_STRICT_WARN] == r->warnings;
}

/* The finding of @f is there and nothing but its consequences with it */
static bool as_planted(const struct fault *f,
		       const struct refs_strict_report *r)
{
	bool found = false, other = false;
	char pair[64];
	u32 i;

	for (i = 0; i < r->n; i++) {
		const struct refs_strict_finding *x = &r->f[i];
		bool same = !strcmp(x->check, f->check) &&
			    !strcmp(x->fact, f->fact);

		if (same && x->sev == f->sev && strstr(x->text, f->text)) {
			found = true;
			continue;
		}
		snprintf(pair, sizeof(pair), "%s/%s ", x->check, x->fact);
		if (x->sev == REFS_STRICT_INFO || same ||
		    !strcmp(f->also, ALL) || strstr(f->also, pair))
			continue;
		other = true;
	}
	return found && !other;
}

/* A volume the faults are planted on */
struct base {
	struct refs_dev *dev;
	char name[80];
	bool built;
};

#define MAX_BASES	16

static u32 bases(struct kunit *test, struct base *b)
{
	const char *env = getenv("REFS_STRICT_V1X_IMAGES");
	char *list, *one, *save = NULL, *at;
	struct refs_dev *file;
	u32 n = 0;
	u64 bytes;
	u8 minor, *img;

	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_RARE, &bytes);
		KUNIT_EXPECT_NOT_NULL(test, img);
		if (!img)
			return n;
		KUNIT_EXPECT_EQ(test, refs_memdev_create(img, bytes,
							 &b[n].dev), 0);
		refs_free(img);
		b[n].built = true;
		snprintf(b[n++].name, sizeof(b->name), "builder 1.%u", minor);
	}
	list = env ? strdup(env) : NULL;
	for (one = list ? strtok_r(list, ":", &save) : NULL;
	     one && n < MAX_BASES; one = strtok_r(NULL, ":", &save)) {
		at = strrchr(one, '@');
		if (at)
			*at++ = 0;
		KUNIT_EXPECT_EQ(test, refs_filedev_open(one, &file), 0);
		KUNIT_EXPECT_EQ(test, refs_slicedev_create(file, at ? strtoull(at, NULL, 0) : 0,
							   &b[n].dev), 0);
		at = strrchr(one, '/');
		b[n].built = false;
		snprintf(b[n++].name, sizeof(b->name), "%s", at ? at + 1 : one);
	}
	free(list);
	return n;
}

static void bases_put(struct base *b, u32 n)
{
	while (n--)
		refs_dev_put(b[n].dev);
}

static void still_clean(struct kunit *test, struct ed *e)
{
	struct refs_strict_report r;

	KUNIT_EXPECT_EQ(test, run(e, &r), 0);
	KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
	if (r.errors || r.warnings)
		show(&r);
	refs_strict_free(&r);
}

/* No finding on a volume without a fault */
static void v1x_strict_clean(struct kunit *test)
{
	struct base b[MAX_BASES] = { 0 };
	struct refs_strict_report r;
	u32 i, n = bases(test, b);
	struct ed e;
	int ret;

	for (i = 0; i < n; i++) {
		KUNIT_ASSERT_EQ(test, ed_open(&e, b[i].dev), 0);
		KUNIT_EXPECT_EQ(test, run(&e, &r), 0);
		KUNIT_EXPECT_EQ(test, r.errors, 0);
		KUNIT_EXPECT_EQ(test, r.warnings, 0);
		KUNIT_EXPECT_TRUE(test, r.clean);
		if (r.errors || r.warnings)
			show(&r);
		if (b[i].built) {
			KUNIT_EXPECT_EQ(test, r.dirs, 7);
			KUNIT_EXPECT_EQ(test, r.files, 23);
			KUNIT_EXPECT_EQ(test, r.names, 27);
			KUNIT_EXPECT_EQ(test, r.alloc_rows, 5);
			KUNIT_EXPECT_EQ(test, r.last_id, 0x705ULL);
		}
		refs_strict_free(&r);
		/* a dead row with its flag is Windows' own form (F-V1X-034) */
		KUNIT_EXPECT_EQ(test, leaf_edit(&e, E_DEAD_OK), 0);
		KUNIT_EXPECT_EQ(test, run(&e, &r), 0);
		KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
		refs_strict_free(&r);
		/* so are a file row without flag 0x8, as after a move
		 * (F-V1X-053), a cluster of a table without a page and a
		 * record with its rows in a page (F-V1X-051, F-V1X-045)
		 */
		KUNIT_EXPECT_EQ(test, f_rowflag8(&e), 0);
		KUNIT_EXPECT_EQ(test, spare_cluster(&e), 0);
		/* and a table 0x0D of two leaves, one empty (F-V1X-044), the
		 * reparse point of a file (F-V1X-056)
		 */
		ret = rec_tree(&e, T_LEAF);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		ret = grow(&e, ROOT_0D, i % 2 ? SEP_HIGHER : SEP_OK);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		ret = f_reparse_ok(&e);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		still_clean(test, &e);
		ed_close(&e);
		/* an inner page in a record, a separator Windows made up
		 * (F-V1X-057), a cleared sparse flag (F-V1X-052)
		 */
		KUNIT_ASSERT_EQ(test, ed_open(&e, b[i].dev), 0);
		ret = rec_tree(&e, T_INNER);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		ret = made_up(&e);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		if (e.minor == 2)
			KUNIT_EXPECT_EQ(test, f_cleared(&e), 0);
		still_clean(test, &e);
		ed_close(&e);
		/* a page of a moved file with the ID of a folder that is gone
		 * or another one's (F-V1X-045), a removed folder without the
		 * one above it (F-V1X-053)
		 */
		KUNIT_ASSERT_EQ(test, ed_open(&e, b[i].dev), 0);
		ret = file_page(&e, i % 2 ? GONE_ID : 0x701, true);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		ret = upper_gone(&e, true);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		still_clean(test, &e);
		ed_close(&e);
		/* the row count of a stream table or of a file's record, with
		 * pages or without (F-V1X-045 (b)): a hint of Windows' own
		 */
		KUNIT_ASSERT_EQ(test, ed_open(&e, b[i].dev), 0);
		KUNIT_EXPECT_EQ(test, f_rows_leaf(&e), 0);
		KUNIT_EXPECT_EQ(test, f_rows_filerec(&e), 0);
		still_clean(test, &e);
		/* rows of before a mount are not counted, only taken off */
		KUNIT_EXPECT_EQ(test, f_rows_minus(&e), 0);
		still_clean(test, &e);
		ret = f_rows_stream(&e);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		ret = f_rows_rec(&e);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && !b[i].built));
		still_clean(test, &e);
		ed_close(&e);
		/* a stream in parts (F-V1X-045) */
		KUNIT_ASSERT_EQ(test, ed_open(&e, b[i].dev), 0);
		ret = rec_tree(&e, T_PARTS);
		KUNIT_EXPECT_TRUE(test, !ret || (ret == N_A && (!b[i].built ||
								e.minor == 1)));
		still_clean(test, &e);
		ed_close(&e);
	}
	bases_put(b, n);
}

/* Every fault on every volume */
static void v1x_strict_faults(struct kunit *test)
{
	bool used[ARRAY_SIZE(faults)] = { false };
	struct base b[MAX_BASES] = { 0 };
	struct refs_strict_report r;
	u32 i, k, n = bases(test, b);
	struct ed e;

	for (i = 0; i < n; i++) {
		u32 found = 0, none = 0;

		for (k = 0; k < ARRAY_SIZE(faults); k++) {
			const struct fault *f = &faults[k];
			int ret;

			KUNIT_ASSERT_EQ(test, ed_open(&e, b[i].dev), 0);
			ret = f->plant(&e);
			if (ret == N_A) {
				none++;
				ed_close(&e);
				if (!b[i].built)
					printf("        # %s: no place for: %s\n",
					       b[i].name, f->name);
				continue;
			}
			KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s: %s", b[i].name,
					    f->name);
			ret = run(&e, &r);
			KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s: %s", b[i].name,
					    f->name);
			KUNIT_EXPECT_TRUE(test, sane(&r));
			if (as_planted(f, &r)) {
				found++;
				used[k] = true;
			} else {
				KUNIT_EXPECT_TRUE(test, false);
				printf("        # %s: %s: not found as planted\n",
				       b[i].name, f->name);
				show(&r);
			}
			refs_strict_free(&r);
			ed_close(&e);
		}
		printf("        # %s: %u faults found, %u have no place there\n",
		       b[i].name, found, none);
	}
	/* each has a place on one of the builder's volumes at least */
	for (k = 0; k < ARRAY_SIZE(faults); k++)
		KUNIT_EXPECT_EQ_MSG(test, used[k], true, "%s: planted nowhere",
				    faults[k].name);
	for (k = 0; k < ARRAY_SIZE(faults); k++)
		if (!used[k])
			printf("        # planted nowhere: %s\n", faults[k].name);
	bases_put(b, n);
}

/*
 * A volume not shut down cleanly: sizes may be behind (a warning), the rest
 * holds as on a clean one
 */
static void v1x_strict_unclean(struct kunit *test)
{
	struct refs_strict_report r;
	struct refs_dev *dev;
	struct ed e;
	u64 bytes;
	u8 *img = rb_v1x_volume(2, RB_V1X_UNCLEAN, &bytes);

	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
	refs_free(img);
	KUNIT_ASSERT_EQ(test, ed_open(&e, dev), 0);
	KUNIT_EXPECT_EQ(test, run(&e, &r), 0);
	KUNIT_EXPECT_FALSE(test, r.clean);
	KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
	refs_strict_free(&r);
	KUNIT_EXPECT_EQ(test, f_size(&e), 0);
	KUNIT_EXPECT_EQ(test, run(&e, &r), 0);
	KUNIT_EXPECT_EQ(test, r.errors, 0);
	KUNIT_EXPECT_EQ(test, r.warnings, 1);
	refs_strict_free(&r);
	KUNIT_EXPECT_EQ(test, f_al_page_0c(&e), 0);
	KUNIT_EXPECT_EQ(test, run(&e, &r), 0);
	KUNIT_EXPECT_EQ(test, r.errors, 1);
	refs_strict_free(&r);
	ed_close(&e);
	refs_dev_put(dev);
}

/* 4096-byte sectors change nothing but the boot sector (F-WR-092) */
static void v1x_strict_4kn(struct kunit *test)
{
	struct refs_strict_report r;
	struct refs_dev *dev;
	struct ed e;
	u64 bytes;
	u8 minor, *img;

	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_MORE, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		rb_v1x_to_4kn(img, bytes);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
		refs_free(img);
		KUNIT_ASSERT_EQ(test, ed_open(&e, dev), 0);
		KUNIT_EXPECT_EQ(test, run(&e, &r), 0);
		KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
		KUNIT_EXPECT_EQ(test, r.files, 22);
		refs_strict_free(&r);
		KUNIT_EXPECT_EQ(test, f_r2_page(&e), 0);
		KUNIT_EXPECT_EQ(test, run(&e, &r), 0);
		KUNIT_EXPECT_EQ(test, r.errors, 1);
		refs_strict_free(&r);
		ed_close(&e);
		refs_dev_put(dev);
	}
}

static u32 rnd(u32 *s)
{
	*s ^= *s << 13;
	*s ^= *s >> 17;
	*s ^= *s << 5;
	return *s;
}

/* A page of a random tree: a global table or an object's */
static int random_page(struct ed *e, struct path *p, u32 *s)
{
	u32 r = rnd(s) % 12, n;
	struct next_id id = { .after = 0 };
	struct hit t;
	int ret;

	if (r < 6) {
		ret = open_global(e, p, r);
	} else if (r < 9) {
		static const u64 sys[3] = { 0x500, 0x520, 0x530 };

		ret = open_object(e, p, sys[r - 6]);
	} else {
		for (n = rnd(s) % 8 + 1; n; n--) {
			ret = find_global(e, p, ROOT_OBJ, m_next,
					  (uintptr_t)&id, &t);
			path_free(p);
			if (ret)
				break;
			id.after = id.id;
		}
		ret = open_object(e, p, id.id);
	}
	while (!ret && top(p)[p->lv[p->n - 1].node + 0x0C] && rnd(s) % 4) {
		u8 *h = top(p) + p->lv[p->n - 1].node;

		row_at(h, rnd(s) % nrows(h), &t);
		ret = push(e, p, t.val - top(p), 0x38);
	}
	return ret;
}

/*
 * One to three random bytes in a random page under valid checksums: no crash,
 * no hang, a report whose totals are right. Three quarters of the changes go
 * to the used part of the page.
 */
static void v1x_strict_random(struct kunit *test)
{
	const char *env = getenv("REFS_STRICT_V1X_FLIPS");
	u32 i, k, j, n, flips = env ? strtoul(env, NULL, 0) : 150;
	struct base b[MAX_BASES] = { 0 };
	struct refs_strict_report r;
	u32 seed = 0x57057057, dirty = 0;
	struct path p;
	struct ed e;

	n = bases(test, b);
	for (i = 0; i < n; i++) {
		for (k = 0; k < flips; k++) {
			u32 used;
			u8 *h;

			KUNIT_ASSERT_EQ(test, ed_open(&e, b[i].dev), 0);
			if (random_page(&e, &p, &seed)) {
				path_free(&p);
				ed_close(&e);
				continue;
			}
			h = top(&p) + p.lv[p.n - 1].node;
			used = h - top(&p) + refs_le32(h + 4);
			if (used > BS || rnd(&seed) % 4 == 0)
				used = BS;
			for (j = rnd(&seed) % 3; j < 3; j++)
				top(&p)[rnd(&seed) % used] = rnd(&seed);
			KUNIT_EXPECT_EQ(test, seal(&e, &p), 0);
			if (!run(&e, &r)) {
				KUNIT_EXPECT_TRUE(test, sane(&r));
				dirty += r.errors || r.warnings;
				refs_strict_free(&r);
			}
			ed_close(&e);
		}
	}
	KUNIT_EXPECT_GT(test, dirty, flips / 2);
	bases_put(b, n);
}

static struct kunit_case refs_strict_v1x_test_cases[] = {
	KUNIT_CASE(v1x_strict_clean),
	KUNIT_CASE(v1x_strict_faults),
	KUNIT_CASE(v1x_strict_unclean),
	KUNIT_CASE(v1x_strict_4kn),
	KUNIT_CASE(v1x_strict_random),
	{}
};

static struct kunit_suite refs_strict_v1x_test_suite = {
	.name = "refs_strict_v1x",
	.test_cases = refs_strict_v1x_test_cases,
};

kunit_test_suite(refs_strict_v1x_test_suite);
