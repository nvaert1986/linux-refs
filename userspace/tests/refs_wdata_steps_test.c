// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wdata_steps_test.c - the data writer against Windows' own step
 * captures (spec 035 T009 to T014, T019, T021): plain images of the RE
 * track's step labs, one per step, cleanly dismounted (REFS_W20_DIR, the
 * w20steps export; skipped without it). For every file whose unnamed data
 * changed between two steps, the change is replayed on the earlier image
 * (a writable overlay, nothing is written to the image) through
 * refs_wdata_write(), _extend() and _truncate(), and the result is
 * compared with the later image:
 *  - the bytes and the size;
 *  - the state of every cluster (hole, unwritten, written, checksummed);
 *  - which clusters moved: in place where Windows wrote in place, to new
 *    clusters where Windows copied on write (F-WR-027 (3), F-WR-048 (3));
 *  - the stream table's summary area (sizes, F-REC-057 to F-REC-062);
 *  - the rows except their LCNs and digests where Windows' split shape is
 *    the writer's (FR-009 does not require it: counted, not failed).
 * The replayed change is found from the bytes: a truncate, a write of the
 * changed range, an extend for the zero tail of a SetLength.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_attr.h"
#include "refs_btree.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_user.h"
#include "refs_walloc.h"
#include "refs_wdata.h"
#include "refs_wext.h"
#include "refs_wres.h"
#include "tests/refs_overlay.h"

#define MAX_DATA	(16u << 20)
#define MAX_FILES	4096

/* The step labs replayed: experiment, version, steps */
static const struct srun {
	u16 exp;
	u8 minor;
	u8 steps;
} sruns[] = {
	{ 187, 4, 4 }, { 188, 7, 4 }, { 189, 14, 4 },	/* Q-058 plain data */
	{ 209, 4, 6 }, { 210, 4, 6 }, { 211, 7, 6 },	/* Q-060 integrity */
	{ 212, 7, 6 }, { 213, 14, 6 }, { 214, 14, 6 },
	{ 230, 14, 3 }, { 231, 14, 3 },			/* Q-060 part 6 */
	{ 475, 4, 2 }, { 476, 7, 2 }, { 477, 14, 2 },	/* Q-060 rest, T023 */
};

struct sstats {
	u32 files, replayed, same_data, same_state, same_moves, same_sum;
	u32 same_shape, skipped, cow, inplace;
};

/* A writable overlay over a read-only image: writes become patches */
static int ow_read(struct refs_dev *d, u64 off, void *buf, size_t len)
{
	return refs_dev_read(d->priv, off, buf, len);
}

static u32 ow_writes;	/* writes through any overlay, for T022 */

static int ow_write(struct refs_dev *d, u64 off, const void *buf, size_t len)
{
	ow_writes++;
	return refs_overlay_patch(d->priv, off, buf, len);
}

static void ow_release(struct refs_dev *d)
{
	refs_dev_put(d->priv);
	free(d);
}

static const struct refs_dev_ops ow_ops = {
	.read = ow_read, .write = ow_write, .release = ow_release,
};

struct simg {
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct refs_alloc *al;
	struct refs_walloc_ops ops;	/* 031's allocator, data from it */
};

static int simg_open(const char *path, bool rw, struct simg *im)
{
	struct refs_dev *file = NULL, *ov = NULL;
	int ret;

	memset(im, 0, sizeof(*im));
	ret = refs_filedev_open(path, &file);
	if (ret)
		return ret;
	if (rw) {
		ret = refs_overlay_create(file, &ov);
		if (ret) {
			refs_dev_put(file);
			return ret;
		}
		im->dev = calloc(1, sizeof(*im->dev));
		if (!im->dev) {
			refs_dev_put(ov);
			return -ENOMEM;
		}
		im->dev->ops = &ow_ops;
		im->dev->priv = ov;
		im->dev->size = ov->size;
		im->dev->writable = true;
	} else {
		im->dev = file;
	}
	ret = refs_volume_open(im->dev, NULL, &im->vol);
	if (!ret)
		ret = refs_ns_open(im->vol, &im->ns);
	if (!ret && rw) {
		im->al = calloc(1, sizeof(*im->al));
		ret = im->al ? refs_alloc_open(im->vol, NULL, im->al) : -ENOMEM;
		refs_alloc_walloc_ops(&im->ops);
	}
	return ret;
}

static void simg_close(struct simg *im)
{
	if (im->al) {
		refs_alloc_release(im->al);
		free(im->al);
	}
	refs_ns_close(im->ns);
	refs_volume_close(im->vol);
	refs_dev_put(im->dev);
}

/* Every file of a volume by path (UTF-16LE, '/' between components) */
struct spath {
	u8 p[1024];
	u16 len;
};

struct swalk {
	struct spath *f;
	u32 n;
	u8 prefix[1024];
	u16 plen;
	u64 dirs[MAX_FILES];
	u16 dlen[MAX_FILES];
	u8 dpath[MAX_FILES][256];
	u32 nd;
};

static int collect(void *ctx, const struct refs_entry *e)
{
	struct swalk *w = ctx;
	u16 len = w->plen + (w->plen ? 1 : 0) + e->name_len;

	if (len > 255 || w->n >= MAX_FILES)
		return 0;
	if (e->is_dir) {
		if (w->nd >= MAX_FILES)
			return 0;
		memcpy(w->dpath[w->nd], w->prefix, 2 * w->plen);
		if (w->plen)
			refs_put_le16(w->dpath[w->nd] + 2 * w->plen, '/');
		memcpy(w->dpath[w->nd] + 2 * (len - e->name_len), e->name,
		       2 * e->name_len);
		w->dlen[w->nd] = len;
		w->dirs[w->nd++] = e->dir_id;
		return 0;
	}
	memcpy(w->f[w->n].p, w->prefix, 2 * w->plen);
	if (w->plen)
		refs_put_le16(w->f[w->n].p + 2 * w->plen, '/');
	memcpy(w->f[w->n].p + 2 * (len - e->name_len), e->name,
	       2 * e->name_len);
	w->f[w->n].len = len;
	w->n++;
	return 0;
}

static void walk(struct simg *im, struct swalk *w)
{
	u32 i;

	w->nd = 0;
	w->n = 0;
	w->plen = 0;
	refs_ns_list(im->ns, REFS_NS_ROOT, 0, collect, w);
	for (i = 0; i < w->nd; i++) {
		memcpy(w->prefix, w->dpath[i], 2 * w->dlen[i]);
		w->plen = w->dlen[i];
		refs_ns_list(im->ns, w->dirs[i], 0, collect, w);
	}
}

/* One file's unnamed data as the reader sees it */
struct sfile {
	struct refs_stream *s;
	struct refs_stream_info info;
	struct refs_wext_map m;
	bool integrity;
	u8 *data;
	u8 tsum[96];
	bool has_tsum;
};

static int load_row(void *ctx, const struct refs_row *row)
{
	return refs_wext_load_row(ctx, row->val, row->val_len);
}

struct tsum_ctx {
	struct sfile *f;
	u8 minor;
};

/* The whole embedded stream table value of the unnamed data, for T009 */
struct tval_ctx {
	u8 val[4096];
	u32 len;
	bool v34;	/* 3.4: the 0x80 row is the table, no element key */
};

static int get_tval(void *ctx, const struct refs_attr *a)
{
	struct tval_ctx *t = ctx;

	if (a->type == 0x80 &&
	    (t->v34 || (a->has_elem && a->elem[0] == 0x1000)) &&
	    a->len <= sizeof(t->val)) {
		memcpy(t->val, a->val, a->len);
		t->len = a->len;
	}
	return 0;
}

/* The summary area of the embedded stream table (F-REC-057 to F-REC-062) */
static int get_tsum(void *ctx, const struct refs_attr *a)
{
	struct tsum_ctx *t = ctx;
	struct refs_iroot ir;

	if (a->type != 0x80 || (t->minor != 4 && !(a->has_elem &&
						   a->elem[0] == 0x1000)))
		return 0;
	if (refs_iroot_parse(a->val, a->len, &ir) || a->len < 0x28 + 96)
		return 0;
	memcpy(t->f->tsum, a->val + 0x28, 96);
	t->f->has_tsum = true;
	return 0;
}

static int sfile_open(struct simg *im, const struct spath *p,
		      const struct refs_wext_geom *g, struct sfile *f)
{
	struct refs_entry e;
	struct refs_recval rv;
	struct tsum_ctx t = { .f = f, .minor = im->vol->vbr.minor };
	u8 nb[1024];
	u32 done;
	int ret;

	memset(f, 0, sizeof(*f));
	refs_wext_init(&f->m, g);
	ret = refs_ns_resolve(im->ns, p->p, p->len, &e, nb);
	if (ret || e.is_dir)
		return ret ? ret : -EISDIR;
	ret = refs_ns_record(im->ns, &e, &rv);
	if (ret)
		return ret;
	f->integrity = rv.rec.attributes_raw & 0x8000;
	refs_attr_iter(im->vol, &rv, get_tsum, &t);
	refs_recval_free(&rv);
	ret = refs_stream_open(im->ns, &e, REFS_S_DATA_RAW, NULL, 0, &f->s);
	if (ret)
		return ret;
	refs_stream_stat(f->s, &f->info);
	if (f->info.size > MAX_DATA)
		return -EFBIG;
	f->data = calloc(1, MAX_DATA + 65536);
	if (!f->data)
		return -ENOMEM;
	if (f->info.size) {
		ret = refs_stream_read(f->s, 0, f->data, (u32)f->info.size, &done);
		if (ret)
			return ret;
	}
	if (!f->info.resident)
		ret = refs_stream_rows(f->s, load_row, &f->m);
	return ret;
}

static void sfile_close(struct sfile *f)
{
	if (f->s)
		refs_stream_close(f->s);
	refs_wext_free(&f->m);
	free(f->data);
}

/* The state of cluster @vcn: 0 hole, else the run's flags; its LCN */
static u16 state_at(const struct refs_wext_map *m, u64 vcn, u64 *vlcn)
{
	u32 i;

	for (i = 0; i < m->n; i++)
		if (vcn >= m->r[i].vcn && vcn < m->r[i].vcn + m->r[i].n) {
			*vlcn = m->r[i].vlcn + vcn - m->r[i].vcn;
			return m->r[i].flags;
		}
	*vlcn = 0;
	return 0;
}

/*
 * A SetLength before the write: @b holds an unwritten cluster in the zero
 * bytes between the old end @s0 and the first new byte @f (F-WR-058)
 */
static bool set_length_first(const struct refs_wdata_ctx *c,
			     const struct sfile *b, u64 s0, u64 f)
{
	u32 cs = c->v->cluster_size;
	u64 vcn, lcn;

	for (vcn = (s0 + cs - 1) / cs; (vcn + 1) * cs <= f; vcn++)
		if (state_at(&b->m, vcn, &lcn) == REFS_WEXT_UNWRITTEN)
			return true;
	return false;
}

/* Replay the change from @a to @b on @c (its map is @a's, its size too) */
static int replay(struct refs_wdata_ctx *c, const struct sfile *a,
		  const struct sfile *b)
{
	u64 s0 = a->info.size, s1 = b->info.size, common = s0 < s1 ? s0 : s1;
	u64 d0 = U64_MAX, d1 = 0, i, tail = s0;
	int ret = 0;

	for (i = 0; i < common; i++)
		if (a->data[i] != b->data[i]) {
			if (d0 == U64_MAX)
				d0 = i;
			d1 = i + 1;
		}
	for (i = s0; i < s1; i++)
		if (b->data[i])
			tail = i + 1;
	if (tail > s0) {
		u64 f = s0;

		while (f < tail && !b->data[f])
			f++;
		if (d0 == U64_MAX && set_length_first(c, b, s0, f)) {
			/* SetLength, then the write into its range (T012) */
			ret = refs_wdata_extend(c, s1);
			d0 = f;
		} else if (d0 == U64_MAX) {
			d0 = s0;
		}
		d1 = tail;
	}
	if (!ret && d0 != U64_MAX)
		ret = refs_wdata_write(c, d0, b->data + d0, (u32)(d1 - d0));
	if (ret && getenv("WS_DEBUG")) {
		u32 k;

		printf("        # write %llu+%llu: %d why %d; runs:",
		       (unsigned long long)d0, (unsigned long long)(d1 - d0), ret,
		       (int)((struct refs_alloc *)c->al_ctx)->why);
		for (k = 0; k < c->m->n; k++)
			printf(" %llu+%u/%x", (unsigned long long)c->m->r[k].vcn,
			       c->m->r[k].n, c->m->r[k].flags);
		printf("\n");
	}
	if (!ret && s1 > c->size)
		ret = refs_wdata_extend(c, s1);
	if (!ret && s1 < c->size)
		ret = refs_wdata_truncate(c, s1);
	return ret;
}

static void compare(struct kunit *test, struct simg *ia, struct sfile *a,
		    struct sfile *b, const struct spath *p, struct sstats *st)
{
	const struct refs_vbr *v = &ia->vol->vbr;
	struct refs_wdata_ctx c = {};
	struct refs_wext_map m;
	u32 cs = v->cluster_size, tlen;
	u64 vcn, ncl;
	u8 *back = calloc(1, MAX_DATA + 65536), *tbl = malloc(65536);
	bool same_state = true, same_moves = true, cow = false, inpl = false;
	int ret;

	KUNIT_ASSERT_TRUE(test, back && tbl);
	KUNIT_ASSERT_EQ(test, refs_wext_clone(&m, &a->m), 0);
	c.dev = ia->dev;
	c.v = v;
	c.cmap = &ia->vol->cmap;
	c.al = &ia->ops;
	c.al_ctx = ia->al;
	c.m = &m;
	c.size = a->info.size;
	c.sparse = a->info.sparse;
	c.integrity = a->integrity;
	ret = replay(&c, a, b);
	if (ret) {
		printf("        # replay of a %llu-byte file refused: %d\n",
		       (unsigned long long)a->info.size, ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		goto out;
	}
	st->replayed++;
	KUNIT_EXPECT_EQ(test, c.size, b->info.size);
	if (c.size)
		KUNIT_EXPECT_EQ(test, refs_wdata_read(&c, 0, back, (u32)c.size),
				0);
	if (c.size == b->info.size && !memcmp(back, b->data, c.size))
		st->same_data++;
	else
		KUNIT_EXPECT_TRUE(test, false);	/* replayed bytes differ */
	ncl = (b->info.size + cs - 1) / cs;
	for (vcn = 0; vcn < ncl; vcn++) {
		u64 la, lb, lo;
		u16 fa = state_at(&a->m, vcn, &la);
		u16 fb = state_at(&b->m, vcn, &lb);
		u16 fo = state_at(&m, vcn, &lo);

		if (fo != fb)
			same_state = false;
		/* a written cluster kept or moved, as Windows did */
		if (fa && fa != REFS_WEXT_UNWRITTEN && fb && fo) {
			bool wmoved = la != lb, omoved = la != lo;

			if (wmoved != omoved)
				same_moves = false;
			if (wmoved)
				cow = true;
			else
				inpl = true;
		}
	}
	st->same_state += same_state;
	st->same_moves += same_moves;
	st->cow += cow;
	st->inplace += inpl;
	KUNIT_EXPECT_TRUE(test, same_state);
	KUNIT_EXPECT_TRUE(test, same_moves);
	/* the summary area of the table we would store, against Windows' */
	if (b->has_tsum &&
	    !refs_wres_table(v, &m, c.size, c.integrity, c.sparse, tbl, 65536,
			     &tlen)) {
		if (!memcmp(tbl + 0x28, b->tsum, 96)) {
			st->same_sum++;
		} else {
			KUNIT_EXPECT_TRUE(test, false);	/* summary differs */
			if (getenv("WS_DEBUG")) {
				u32 k;

				for (k = 0; k < 96; k++)
					if (tbl[0x28 + k] != b->tsum[k])
						printf("        #  sum +0x%x %02x %02x\n",
						       k, tbl[0x28 + k], b->tsum[k]);
			}
		}
	} else {
		st->same_sum++;	/* multi-level: the table writer's (032) */
	}
	/* the rows but their LCNs and digests, where the shape is ours */
	if (m.n == b->m.n) {
		u32 i;
		bool same = true;

		for (i = 0; i < m.n; i++)
			if (m.r[i].vcn != b->m.r[i].vcn ||
			    m.r[i].n != b->m.r[i].n ||
			    m.r[i].flags != b->m.r[i].flags)
				same = false;
		st->same_shape += same;
	}
	if (!same_state || !same_moves) {
		char name[256];
		u16 k;

		for (k = 0; k < p->len && k < 255; k++)
			name[k] = (char)refs_le16(p->p + 2 * k);
		name[k] = 0;
		printf("        # %s: %llu -> %llu bytes, state %d moves %d\n",
		       name, (unsigned long long)a->info.size,
		       (unsigned long long)b->info.size, same_state, same_moves);
	}
out:
	refs_wext_free(&m);
	free(back);
	free(tbl);
}

static void one_pair(struct kunit *test, const char *dir, const struct srun *r,
		     u32 step, struct sstats *st)
{
	char pa[4200], pb[4200];
	struct simg ia, ib;
	struct swalk *w = calloc(1, sizeof(*w));
	struct refs_wext_geom g;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, w);
	w->f = calloc(MAX_FILES, sizeof(*w->f));
	KUNIT_ASSERT_NOT_NULL(test, w->f);
	snprintf(pa, sizeof(pa), "%s/exp%u_step%02u.raw", dir, r->exp, step - 1);
	snprintf(pb, sizeof(pb), "%s/exp%u_step%02u.raw", dir, r->exp, step);
	KUNIT_ASSERT_EQ(test, simg_open(pa, true, &ia), 0);
	KUNIT_ASSERT_EQ(test, simg_open(pb, false, &ib), 0);
	KUNIT_ASSERT_EQ(test, ia.vol->vbr.minor, r->minor);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&ia.vol->vbr, &g), 0);
	walk(&ib, w);
	for (i = 0; i < w->n; i++) {
		struct sfile *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));

		KUNIT_ASSERT_TRUE(test, a && b);
		if (sfile_open(&ia, &w->f[i], &g, a) ||
		    sfile_open(&ib, &w->f[i], &g, b)) {
			sfile_close(a);
			sfile_close(b);
			free(a);
			free(b);
			continue;
		}
		st->files++;
		if (a->info.size == b->info.size &&
		    !memcmp(a->data, b->data, a->info.size)) {
			/* unchanged */
		} else if (a->info.resident || b->info.resident ||
			   a->integrity != b->integrity ||
			   a->info.sparse != b->info.sparse) {
			st->skipped++;	/* residence, switches: elsewhere */
		} else {
			compare(test, &ia, a, b, &w->f[i], st);
		}
		sfile_close(a);
		sfile_close(b);
		free(a);
		free(b);
	}
	simg_close(&ia);
	simg_close(&ib);
	free(w->f);
	free(w);
}

/*
 * T009: the 3.14 conversion of a 2,048-byte file against Windows' (EXP-726
 * s1, r\\): our stream table equals Windows' in every byte but the LCN
 */
static void wdata_steps_convert(struct kunit *test)
{
	const char *dir = getenv("REFS_W20_DIR");
	char pa[4200], pb[4200];
	struct simg ia, ib;
	struct swalk *w;
	struct refs_wext_geom g;
	u32 i, found = 0, equal = 0;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	w = calloc(1, sizeof(*w));
	KUNIT_ASSERT_NOT_NULL(test, w);
	w->f = calloc(MAX_FILES, sizeof(*w->f));
	KUNIT_ASSERT_NOT_NULL(test, w->f);
	snprintf(pa, sizeof(pa), "%s/exp726_step00.raw", dir);
	snprintf(pb, sizeof(pb), "%s/exp726_step01.raw", dir);
	KUNIT_ASSERT_EQ(test, simg_open(pa, true, &ia), 0);
	KUNIT_ASSERT_EQ(test, simg_open(pb, false, &ib), 0);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&ib.vol->vbr, &g), 0);
	walk(&ib, w);
	for (i = 0; i < w->n; i++) {
		struct sfile *b = calloc(1, sizeof(*b));
		struct tval_ctx *tv = calloc(1, sizeof(*tv));
		struct refs_wdata_ctx c = {};
		struct refs_wext_map m;
		struct refs_entry e;
		struct refs_recval rv;
		u8 nb[1024], ours[4096], lb[8];
		u32 tlen, k, hits = 0;

		KUNIT_ASSERT_TRUE(test, b && tv);
		if (sfile_open(&ib, &w->f[i], &g, b) || b->info.size != 2048 ||
		    b->info.resident || b->integrity || b->m.n != 1 ||
		    refs_ns_resolve(ib.ns, w->f[i].p, w->f[i].len, &e, nb) ||
		    refs_ns_record(ib.ns, &e, &rv))
			goto next;
		refs_attr_iter(ib.vol, &rv, get_tval, tv);
		refs_recval_free(&rv);
		found++;
		refs_wext_init(&m, &g);
		c.dev = ia.dev;
		c.v = &ia.vol->vbr;
		c.cmap = &ia.vol->cmap;
		c.al = &ia.ops;
		c.al_ctx = ia.al;
		c.m = &m;
		KUNIT_ASSERT_EQ(test, refs_wres_convert(&c, b->data, 2048, 2048,
							ours, sizeof(ours), &tlen),
				0);
		KUNIT_EXPECT_EQ(test, tlen, 248);
		/* Windows' LCN replaced by ours, once */
		refs_put_le64(lb, b->m.r[0].vlcn);
		for (k = 0; tv->len >= 8 && k <= tv->len - 8; k++)
			if (!memcmp(tv->val + k, lb, 8)) {
				refs_put_le64(tv->val + k, m.r[0].vlcn);
				hits++;
			}
		/*
		 * Windows wrote the node in the delta-key form (node flag 0x08
		 * and the key index high halves, F-BTREE-060); the writer
		 * writes plain nodes (F-WR-077): those bytes are taken as ours
		 */
		if (hits == 1 && tlen == tv->len) {
			struct refs_iroot ir;

			if (!refs_iroot_parse(tv->val, tv->len, &ir)) {
				u32 h = ir.ihdr_off;
				u32 ks = refs_le32(tv->val + h +
						   REFS_IHDR_KIDX_START_OFF);
				u32 nr = refs_le32(tv->val + h +
						   REFS_IHDR_ROW_COUNT_OFF);

				tv->val[h + REFS_IHDR_NODE_FLAGS_OFF] &= ~0x08;
				for (k = 0; k < nr && h + ks + 4 * k + 4 <= tlen; k++)
					memcpy(tv->val + h + ks + 4 * k + 2,
					       ours + h + ks + 4 * k + 2, 2);
			}
			if (!memcmp(ours, tv->val, tlen))
				equal++;
		}
		refs_wext_free(&m);
next:
		sfile_close(b);
		free(b);
		free(tv);
	}
	printf("        # EXP-726 s1: %u files of 2,048 bytes, %u tables equal\n",
	       found, equal);
	KUNIT_EXPECT_GT(test, found, 0);
	KUNIT_EXPECT_EQ(test, equal, found);
	simg_close(&ia);
	simg_close(&ib);
	free(w->f);
	free(w);
}

/* An ASCII path ("sp/v.bin") as the walk's UTF-16LE path */
static void ascii_path(const char *a, struct spath *p)
{
	for (p->len = 0; a[p->len] && p->len < 255; p->len++)
		refs_put_le16(p->p + 2 * p->len, (u8)a[p->len]);
}

/*
 * T012: F-WR-058's write at 8 MiB into a SetLength range, replayed for one
 * file of a step run (sp\v.bin of EXP-232 to EXP-234 s2: extended to 10
 * MiB, 4 KiB written at 8 MiB): bytes, cluster states (the unwritten run
 * split in three), moves and the table summary equal Windows'
 */
static void wdata_steps_unwritten(struct kunit *test)
{
	static const struct srun runs[] = { { 232, 4, 2 }, { 233, 7, 2 },
					    { 234, 14, 2 } };
	const char *dir = getenv("REFS_W20_DIR");
	u32 k;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	for (k = 0; k < ARRAY_SIZE(runs); k++) {
		char pa[4200], pb[4200];
		struct simg ia, ib;
		struct refs_wext_geom g;
		struct sstats st = {};
		struct spath sp;
		struct sfile *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
		u32 i, unw = 0;

		KUNIT_ASSERT_TRUE(test, a && b);
		ascii_path("sp/v.bin", &sp);
		snprintf(pa, sizeof(pa), "%s/exp%u_step01.raw", dir, runs[k].exp);
		snprintf(pb, sizeof(pb), "%s/exp%u_step02.raw", dir, runs[k].exp);
		KUNIT_ASSERT_EQ(test, simg_open(pa, true, &ia), 0);
		KUNIT_ASSERT_EQ(test, simg_open(pb, false, &ib), 0);
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&ia.vol->vbr, &g), 0);
		KUNIT_ASSERT_EQ(test, sfile_open(&ia, &sp, &g, a), 0);
		KUNIT_ASSERT_EQ(test, sfile_open(&ib, &sp, &g, b), 0);
		for (i = 0; i < b->m.n; i++)
			unw += b->m.r[i].flags == REFS_WEXT_UNWRITTEN;
		compare(test, &ia, a, b, &sp, &st);
		printf("        # EXP-%u s2 sp\\v.bin: %llu -> %llu bytes, ",
		       runs[k].exp, (unsigned long long)a->info.size,
		       (unsigned long long)b->info.size);
		printf("%u runs (%u unwritten): bytes %u, states %u, moves %u, ",
		       b->m.n, unw, st.same_data, st.same_state, st.same_moves);
		printf("summary %u, shape %u\n", st.same_sum, st.same_shape);
		KUNIT_EXPECT_EQ(test, st.replayed, 1);
		/*
		 * 3.4 and 3.7: the unwritten run split in three as Windows
		 * did; 3.14's SetLength took two runs there (the allocator's
		 * choice, FR-009: the shape is counted, not required)
		 */
		if (runs[k].minor != 14) {
			KUNIT_EXPECT_EQ(test, unw, 2);
			KUNIT_EXPECT_EQ(test, st.same_shape, 1);
		}
		sfile_close(a);
		sfile_close(b);
		free(a);
		free(b);
		simg_close(&ia);
		simg_close(&ib);
	}
}

/* The embedded stream table value of one 0x200 set, by stream ID */
struct sset_ctx {
	u64 id;
	u8 val[4096];
	u32 len;
	u8 ref[0x74];
	bool has_ref;
	const u8 *name;
	u16 units;
};

static int get_sset(void *ctx, const struct refs_attr *a)
{
	struct sset_ctx *t = ctx;

	if (a->type == 0xB0 && a->len == 0x74 &&
	    refs_le32(a->val) == 0x10000000 && a->name_len == t->units &&
	    !memcmp(a->name, t->name, 2u * t->units)) {
		memcpy(t->ref, a->val, 0x74);
		t->has_ref = true;
		t->id = refs_le32(a->val + 0x3C);
	}
	return 0;
}

static int get_sset_tbl(void *ctx, const struct refs_attr *a)
{
	struct sset_ctx *t = ctx;

	if (a->type == 0x200 && a->has_sid && a->stream_id == t->id &&
	    a->has_elem && a->elem[0] == 0x1000 && a->len <= sizeof(t->val)) {
		memcpy(t->val, a->val, a->len);
		t->len = a->len;
	}
	return 0;
}

struct snlist {
	u8 name[64][512];
	u16 len[64];
	bool resident[64];
	u32 n;
};

static int list_named(void *ctx, const struct refs_stream_ent *se)
{
	struct snlist *l = ctx;

	if (se->snapshot || l->n >= 64 || se->name_len > 255)
		return 0;
	memcpy(l->name[l->n], se->name, 2u * se->name_len);
	l->len[l->n] = se->name_len;
	l->resident[l->n] = se->resident;
	l->n++;
	return 0;
}

static bool name_is(const u8 *n, u16 units, const char *a)
{
	u16 i;

	for (i = 0; i < units; i++)
		if (!a[i] || refs_le16(n + 2 * i) != (u8)a[i])
			return false;
	return !a[units];
}

/*
 * A one-run stream table of ours against Windows' @val: Windows' LCN
 * replaced by ours (once), the delta-key form and the free gap taken as
 * ours (F-WR-077, F-BTREE-062)
 */
static bool one_run_same(struct refs_wdata_ctx *c, struct refs_wext_map *m,
			 const struct refs_wext_map *wm, bool integ, u8 *val,
			 u32 len, u8 *ours)
{
	struct refs_iroot ir;
	u32 k, hits = 0, tlen, h, ks, nr, re;
	u8 lb[8];

	if (refs_wres_table(c->v, m, c->size, integ, false, ours, 65536,
			    &tlen))
		return false;
	refs_put_le64(lb, wm->r[0].vlcn);
	for (k = 0; len >= 8 && k <= len - 8; k++)
		if (!memcmp(val + k, lb, 8)) {
			refs_put_le64(val + k, m->r[0].vlcn);
			hits++;
		}
	if (hits != 1 || tlen != len || refs_iroot_parse(val, len, &ir))
		return false;
	h = ir.ihdr_off;
	ks = refs_le32(val + h + REFS_IHDR_KIDX_START_OFF);
	nr = refs_le32(val + h + REFS_IHDR_ROW_COUNT_OFF);
	re = refs_le32(val + h + REFS_IHDR_ROWS_END_OFF);
	val[h + REFS_IHDR_NODE_FLAGS_OFF] &= ~0x08;
	if (re < ks && h + ks <= len)
		memset(val + h + re, 0, ks - re);
	for (k = 0; k < nr && h + ks + 4 * k + 4 <= tlen; k++)
		memcpy(val + h + ks + 4 * k + 2, ours + h + ks + 4 * k + 2, 2);
	return !memcmp(ours, val, tlen);
}

/*
 * T026: every non-resident named stream of EXP-726 s1 built from nothing
 * on s0 (the conversion of F-STRM-018 at 2,048 bytes; pw, tr, ex: 100,000
 * bytes, then 100 bytes written at 50,000, a truncate to 70,000, an
 * extend to 120,000): the reference row equals Windows' byte for byte
 * (its ID taken from Windows'), the table summary too, the rows' shape is
 * counted; a table of one run equals Windows' but for the LCN
 */
static void wdata_steps_streams(struct kunit *test)
{
	const char *dir = getenv("REFS_W20_DIR");
	char pa[4200], pb[4200];
	struct simg ia, ib;
	struct swalk *w;
	struct refs_wext_geom g;
	u32 i, j, found = 0, refs_eq = 0, sums_eq = 0, shape_eq = 0, one = 0;
	u32 one_eq = 0;
	u8 *data, *ours;
	struct snlist *sl;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	data = malloc(MAX_DATA);
	ours = malloc(65536);
	sl = malloc(sizeof(*sl));
	KUNIT_ASSERT_TRUE(test, data && ours && sl);
	w = calloc(1, sizeof(*w));
	KUNIT_ASSERT_NOT_NULL(test, w);
	w->f = calloc(MAX_FILES, sizeof(*w->f));
	KUNIT_ASSERT_NOT_NULL(test, w->f);
	snprintf(pa, sizeof(pa), "%s/exp726_step00.raw", dir);
	snprintf(pb, sizeof(pb), "%s/exp726_step01.raw", dir);
	KUNIT_ASSERT_EQ(test, simg_open(pa, true, &ia), 0);
	KUNIT_ASSERT_EQ(test, simg_open(pb, false, &ib), 0);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&ib.vol->vbr, &g), 0);
	walk(&ib, w);
	for (i = 0; i < w->n; i++) {
		struct refs_entry e;
		struct refs_recval rv;
		u8 nb[1024];
		bool integ;

		if (refs_ns_resolve(ib.ns, w->f[i].p, w->f[i].len, &e, nb) ||
		    refs_ns_record(ib.ns, &e, &rv))
			continue;
		integ = rv.rec.attributes_raw & 0x8000;
		sl->n = 0;
		refs_stream_list(ib.ns, &e, list_named, sl);
		for (j = 0; j < sl->n; j++) {
			struct sset_ctx *t = calloc(1, sizeof(*t));
			struct refs_stream *s = NULL;
			struct refs_stream_info info;
			struct refs_wext_map wm, m;
			struct refs_wdata_ctx c = {};
			struct refs_row rows[3];
			u32 done, tlen, k;
			u64 wsize;
			int ret;

			KUNIT_ASSERT_NOT_NULL(test, t);
			refs_wext_init(&wm, &g);
			refs_wext_init(&m, &g);
			if (sl->resident[j] ||
			    refs_stream_open(ib.ns, &e, REFS_S_NAMED, sl->name[j],
					     sl->len[j], &s))
				goto next;
			refs_stream_stat(s, &info);
			if (info.size > MAX_DATA || info.sparse ||
			    (info.size &&
			     refs_stream_read(s, 0, data, (u32)info.size, &done)) ||
			    refs_stream_rows(s, load_row, &wm))
				goto next;
			t->name = sl->name[j];
			t->units = sl->len[j];
			refs_attr_iter(ib.vol, &rv, get_sset, t);
			refs_attr_iter(ib.vol, &rv, get_sset_tbl, t);
			if (!t->has_ref || !t->len)
				goto next;
			found++;
			c.dev = ia.dev;
			c.v = &ia.vol->vbr;
			c.cmap = &ia.vol->cmap;
			c.al = &ia.ops;
			c.al_ctx = ia.al;
			c.m = &m;
			c.integrity = integ;
			wsize = info.size;
			if (name_is(sl->name[j], sl->len[j], "tr") ||
			    name_is(sl->name[j], sl->len[j], "ex"))
				wsize = 100000;
			if (wsize > info.size)
				memset(data + info.size, 0, wsize - info.size);
			ret = refs_wres_convert(&c, data, (u32)wsize, wsize, ours,
						65536, &tlen);
			if (!ret && name_is(sl->name[j], sl->len[j], "pw"))
				ret = refs_wdata_write(&c, 50000, data + 50000, 100);
			if (!ret && wsize > info.size)
				ret = refs_wdata_truncate(&c, info.size);
			if (!ret && wsize < info.size)
				ret = refs_wdata_extend(&c, info.size);
			if (!ret)
				ret = refs_wres_table(c.v, &m, c.size, integ, false, ours,
						      65536, &tlen);
			KUNIT_EXPECT_EQ(test, ret, 0);
			if (ret)
				goto next;
			if (!memcmp(ours + 0x28, t->val + 0x28, 96))
				sums_eq++;
			if (!refs_wres_stream_ref(c.v, sl->name[j], sl->len[j],
						  (u32)t->id, c.size, integ, ours,
						  tlen, rows, ours + 32768, 32768) &&
			    !memcmp(rows[0].val, t->ref, 0x74))
				refs_eq++;
			if (m.n == wm.n) {
				bool same = true;

				for (k = 0; k < m.n; k++)
					if (m.r[k].vcn != wm.r[k].vcn ||
					    m.r[k].n != wm.r[k].n ||
					    m.r[k].flags != wm.r[k].flags)
						same = false;
				shape_eq += same;
			}
			/* one run, not checksummed: the table but its LCN */
			if (m.n == 1 && wm.n == 1 && !integ) {
				one++;
				one_eq += one_run_same(&c, &m, &wm, integ, t->val,
						       t->len, ours);
			}
next:
			if (s)
				refs_stream_close(s);
			refs_wext_free(&wm);
			refs_wext_free(&m);
			free(t);
		}
		refs_recval_free(&rv);
	}
	printf("        # EXP-726 s1: %u non-resident streams: references %u, ",
	       found, refs_eq);
	printf("summaries %u, Windows' shape %u; one-run tables %u of %u equal\n",
	       sums_eq, shape_eq, one_eq, one);
	KUNIT_EXPECT_GT(test, found, 0);
	KUNIT_EXPECT_EQ(test, refs_eq, found);
	KUNIT_EXPECT_EQ(test, sums_eq, found);
	KUNIT_EXPECT_EQ(test, one_eq, one);
	simg_close(&ia);
	simg_close(&ib);
	free(w->f);
	free(w);
	free(data);
	free(ours);
	free(sl);
}

/* The record's stream table value of the unnamed data, as stored */
static int stbl_of(struct simg *im, const struct spath *p, struct tval_ctx *tv)
{
	struct refs_entry e;
	struct refs_recval rv;
	u8 nb[1024];
	int ret;

	ret = refs_ns_resolve(im->ns, p->p, p->len, &e, nb);
	if (!ret)
		ret = refs_ns_record(im->ns, &e, &rv);
	if (ret)
		return ret;
	tv->v34 = im->vol->vbr.minor == 4;
	refs_attr_iter(im->vol, &rv, get_tval, tv);
	refs_recval_free(&rv);
	return 0;
}

/*
 * T022: F-WR-052 on Windows' own images (EXP-220 to EXP-222): on the
 * source image (one byte of the first unit of \int\a1k changed) 100
 * bytes at 500 and the whole 1,024 bytes from 0 both fail with -EIO and
 * write nothing, as Windows' writes failed; Windows' after image holds the
 * same stream table as the source
 */
static void wdata_steps_rmw(struct kunit *test)
{
	const char *dir = getenv("REFS_W20_DIR");
	u32 k;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	for (k = 220; k <= 222; k++) {
		char pa[4200], pb[4200];
		struct simg ia, ib;
		struct refs_wext_geom g;
		struct spath sp;
		struct tval_ctx *ta = calloc(1, sizeof(*ta));
		struct tval_ctx *tb = calloc(1, sizeof(*tb));
		struct refs_wdata_ctx c = {};
		struct refs_wext_map m, m0;
		struct refs_entry e;
		struct refs_recval rv;
		struct refs_stream *s = NULL;
		struct refs_stream_info info;
		u8 nb[1024], buf[1024];
		u32 before, i;

		KUNIT_ASSERT_TRUE(test, ta && tb);
		ascii_path("int/a1k", &sp);
		snprintf(pa, sizeof(pa), "%s/exp%u_rmw.source.raw", dir, k);
		snprintf(pb, sizeof(pb), "%s/exp%u_rmw.after.raw", dir, k);
		KUNIT_ASSERT_EQ(test, simg_open(pa, true, &ia), 0);
		KUNIT_ASSERT_EQ(test, simg_open(pb, false, &ib), 0);
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&ia.vol->vbr, &g), 0);
		KUNIT_ASSERT_EQ(test, stbl_of(&ia, &sp, ta), 0);
		KUNIT_ASSERT_EQ(test, stbl_of(&ib, &sp, tb), 0);
		KUNIT_EXPECT_TRUE(test, ta->len && ta->len == tb->len &&
				  !memcmp(ta->val, tb->val, ta->len));
		KUNIT_ASSERT_EQ(test, refs_ns_resolve(ia.ns, sp.p, sp.len, &e, nb),
				0);
		KUNIT_ASSERT_EQ(test, refs_ns_record(ia.ns, &e, &rv), 0);
		c.integrity = rv.rec.attributes_raw & 0x8000;
		refs_recval_free(&rv);
		KUNIT_ASSERT_TRUE(test, c.integrity);
		refs_wext_init(&m, &g);
		KUNIT_ASSERT_EQ(test, refs_stream_open(ia.ns, &e, REFS_S_DATA_RAW,
						       NULL, 0, &s), 0);
		refs_stream_stat(s, &info);
		KUNIT_ASSERT_EQ(test, refs_stream_rows(s, load_row, &m), 0);
		refs_stream_close(s);
		KUNIT_ASSERT_EQ(test, info.size, 1024);
		KUNIT_ASSERT_EQ(test, refs_wext_clone(&m0, &m), 0);
		c.dev = ia.dev;
		c.v = &ia.vol->vbr;
		c.cmap = &ia.vol->cmap;
		c.al = &ia.ops;
		c.al_ctx = ia.al;
		c.m = &m;
		c.size = info.size;
		memset(buf, 0x77, sizeof(buf));
		before = ow_writes;
		KUNIT_EXPECT_EQ(test, refs_wdata_write(&c, 500, buf, 100), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wdata_write(&c, 0, buf, 1024), -EIO);
		KUNIT_EXPECT_EQ(test, ow_writes, before);
		KUNIT_EXPECT_EQ(test, c.size, 1024);
		KUNIT_EXPECT_EQ(test, m.n, m0.n);
		for (i = 0; i < m.n && i < m0.n; i++)
			KUNIT_EXPECT_TRUE(test, m.r[i].vlcn == m0.r[i].vlcn &&
					  m.r[i].n == m0.r[i].n &&
					  m.r[i].flags == m0.r[i].flags);
		printf("        # EXP-%u: both writes -EIO, nothing written, ", k);
		printf("Windows' table unchanged\n");
		refs_wext_free(&m);
		refs_wext_free(&m0);
		free(ta);
		free(tb);
		simg_close(&ia);
		simg_close(&ib);
	}
}

static void wdata_steps(struct kunit *test)
{
	const char *dir = getenv("REFS_W20_DIR");
	u32 k, s;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	for (k = 0; k < ARRAY_SIZE(sruns); k++) {
		const struct srun *r = &sruns[k];
		struct sstats st = {};

		for (s = 1; s <= r->steps; s++)
			one_pair(test, dir, r, s, &st);
		printf("        # EXP-%u (3.%u): %u replayed of %u files (%u skipped):",
		       r->exp, r->minor, st.replayed, st.files, st.skipped);
		printf(" bytes %u, cluster states %u, moves %u, summaries %u,",
		       st.same_data, st.same_state, st.same_moves, st.same_sum);
		printf(" Windows' shape %u; copy on write %u, in place %u\n",
		       st.same_shape, st.cow, st.inplace);
		KUNIT_EXPECT_GT(test, st.replayed, 0);
	}
}

static struct kunit_case refs_wdata_steps_test_cases[] = {
	KUNIT_CASE(wdata_steps),
	KUNIT_CASE(wdata_steps_convert),
	KUNIT_CASE(wdata_steps_unwritten),
	KUNIT_CASE(wdata_steps_streams),
	KUNIT_CASE(wdata_steps_rmw),
	{}
};

static struct kunit_suite refs_wdata_steps_test_suite = {
	.name = "refs_wdata_steps",
	.test_cases = refs_wdata_steps_test_cases,
};

kunit_test_suite(refs_wdata_steps_test_suite);
