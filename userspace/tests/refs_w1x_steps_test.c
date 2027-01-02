// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_steps_test.c - KUnit-style tests of single operations on ReFS 1.1
 * and 1.2 (spec 057 T045, T047): what an operation changes, byte by byte, and that
 * everything else, on the volume and in the listing, stays what it was.
 * Userspace only, everything in memory.
 *
 * The volumes are those of refs_w1x_session_test.c: the builder's, and with
 * REFS_STRICT_V1X_IMAGES="FILE@OFFSET:..." Windows-made ones, read and never
 * written.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_crc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_name.h"
#include "refs_obj.h"
#include "refs_record.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "refs_upcase.h"
#include "refs_user.h"
#include "refs_usn.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_w1x_ext.h"
#include "refs_w1x_rec.h"
#include "refs_w1x_walk.h"
#include "refs_wdev.h"
#include "refs_wname.h"
#include "refs_wns.h"
#include "refs_wbulk.h"
#include "refs_wtree.h"
#include "refs_wpolicy.h"
#include "refs_wobj.h"
#include "refs_wdirrow.h"
#include "refs_page.h"
#include "refs_ns.h"
#include "refs_btree.h"
#include "refs_wrec.h"
#include "refs_wres.h"
#include "refs_wsd.h"
#include "refs_wtx_int.h"
#include "refs_wver.h"
#include "tests/refs_build.h"
#include "tests/refs_wstep.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define CS		(4U * BS)
#define MAX_VOLS	10
#define NFILES		6
#define MAX_READ	(4U << 20)
#define NAME_KEY	0x30
#define SI		REFS_REC_STDINFO_OFF
#define SI_WRITE	0x08
#define SI_ATTR		0x20
#define REF_TIMES	0x10	/* a folder's row in its parent */
#define REF_ATTR	0x40
#define NOW		0x01DD000000000000ULL
#define ATTR_ARCHIVE	0x20U
#define ATTR_INTEG	0x8000U

struct vol {
	struct refs_dev *dev;
	bool built;
	char name[80];
};

static u32 vols_of(struct kunit *test, struct vol *v, u32 nbuilt)
{
	const char *env = getenv("REFS_STRICT_V1X_IMAGES");
	char *list, *one, *save = NULL, *at;
	struct refs_dev *file;
	u32 n = 0;
	u64 bytes;
	u8 minor, *img;

	/* the last two with a change journal */
	for (n = 0; n < nbuilt; n++) {
		minor = 1 + n % 2;
		img = rb_v1x_volume(minor, n < 2 ? RB_V1X_OK : RB_V1X_JOURNAL, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &v[n].dev), 0);
		refs_free(img);
		v[n].built = true;
		snprintf(v[n].name, sizeof(v->name), "builder-1.%u%s", minor,
			 n < 2 ? "" : "-journal");
	}
	list = env ? strdup(env) : NULL;
	for (one = list ? strtok_r(list, ":", &save) : NULL; one && n < MAX_VOLS;
	     one = strtok_r(NULL, ":", &save)) {
		at = strrchr(one, '@');
		if (at)
			*at++ = 0;
		KUNIT_ASSERT_EQ(test, refs_filedev_open(one, &file), 0);
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, at ? strtoull(at, NULL, 0) : 0,
							   &v[n].dev), 0);
		at = strrchr(one, '/');
		v[n].built = false;
		snprintf(v[n++].name, sizeof(v->name), "%s", at ? at + 1 : one);
	}
	free(list);
	return n;
}

static u32 vols(struct kunit *test, struct vol *v)
{
	return vols_of(test, v, 2);
}

/* The same with the built ones that have a change journal */
static u32 vols_j(struct kunit *test, struct vol *v)
{
	return vols_of(test, v, 4);
}

static void vols_put(struct vol *v, u32 n)
{
	while (n--)
		refs_dev_put(v[n].dev);
}

/* ---- a row of a folder, as stored ---- */

struct file {
	u64 dir;
	u8 key[4 + 2 * 255];	/* the name row's key */
	u16 klen;
	u8 rec[BS];
	u32 len;
	u16 flags;
	struct refs_w1x_sum sum;
};

struct walk {
	struct refs_volume *vol;
	struct file *f;		/* what is found */
	u32 n;
	u32 max;
	const struct file *want;	/* this row only */
	u64 dir;
	bool one;		/* one file per folder */
	bool folders;		/* folders instead of files */
	bool every;		/* files without any data written too */
	bool empty;		/* files with a new file's one attribute row, no data */
	bool sparse;		/* sparse files only */
	bool sums;		/* files with checksums only */
};

struct data_row {
	u8 val[512];
	u32 len;
};

static int data_row_cb(void *ctx, const struct refs_row *row)
{
	struct data_row *d = ctx;

	if (row->key_len < 14 || refs_le16(row->key + 8) != 0x80 ||
	    row->val_len > sizeof(d->val))
		return 0;
	memcpy(d->val, row->val, row->val_len);
	d->len = row->val_len;
	return REFS_ITER_STOP;
}

/* The value of the unnamed data's row of record @f */
static bool data_row(struct refs_volume *vol, const struct file *f,
		     struct data_row *d)
{
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .table_id = f->dir, .emb = f->rec,
			       .emb_len = f->len };

	d->len = 0;
	return refs_tree_iter(&t, data_row_cb, d, NULL) >= 0 && d->len;
}

static int row_cb(void *ctx, const struct refs_row *row)
{
	struct walk *w = ctx;
	struct file *f = &w->f[w->n];
	struct data_row d;

	if (row->val_len > sizeof(f->rec) || row->key_len > sizeof(f->key) ||
	    row->key_len < 4)
		return 0;
	if (w->want && (row->key_len != w->want->klen ||
			memcmp(row->key, w->want->key, row->key_len)))
		return 0;
	if (!w->want && (refs_le16(row->key) != NAME_KEY ||
			 refs_le16(row->key + 2) != (w->folders ? 2 : 1)))
		return 0;
	f->dir = w->dir;
	memcpy(f->key, row->key, row->key_len);
	f->klen = row->key_len;
	memcpy(f->rec, row->val, row->val_len);
	f->len = row->val_len;
	f->flags = row->flags;
	if (w->want) {
		w->n++;
		return REFS_ITER_STOP;
	}
	if (w->folders) {
		if (!(refs_le32(f->rec + REF_ATTR) & 0x400))
			w->n++;
		return w->one || w->n == w->max ? REFS_ITER_STOP : 0;
	}
	if (w->empty) {
		if (!(refs_le32(f->rec + SI + SI_ATTR) & 0x600) &&
		    f->len == REFS_W1X_REC_LEN && refs_le32(f->rec + 0xBC) == 1 &&
		    data_row(w->vol, f, &d) &&
		    !refs_w1x_sum_get(d.val, d.len, &f->sum) && !f->sum.size &&
		    !f->sum.alloc)
			w->n++;
		return w->n == w->max ? REFS_ITER_STOP : 0;
	}
	if (w->sums) {
		if (!(refs_le32(f->rec + SI + SI_ATTR) & ATTR_INTEG) ||
		    !data_row(w->vol, f, &d) || refs_w1x_sum_get(d.val, d.len, &f->sum))
			return 0;
		w->n++;
		return w->n == w->max ? REFS_ITER_STOP : 0;
	}
	/* plain data that is there: what an overwrite may touch */
	if (refs_le32(f->rec + SI + SI_ATTR) & (ATTR_INTEG | 0x400 | 0x1) ||
	    !data_row(w->vol, f, &d) || refs_w1x_sum_get(d.val, d.len, &f->sum) ||
	    (!f->sum.vdl && !w->every && !w->sparse) || f->sum.sparse != w->sparse ||
	    refs_le32(d.val + 8) & 2 ||
	    refs_le16(d.val + REFS_V1X_IROOT_INTEGRITY_OFF))
		return 0;
	w->n++;
	return w->one || w->n == w->max ? REFS_ITER_STOP : 0;
}

static int dir_cb(void *ctx, const struct refs_object *o)
{
	struct walk *w = ctx;
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .root = &o->root, .table_id = o->id };
	int ret;

	if (o->id < 0x600 || w->n == w->max)
		return 0;
	w->dir = o->id;
	ret = refs_tree_iter(&t, row_cb, w, NULL);
	return ret < 0 ? ret : 0;
}

/* Files with plain data, or @folders, one per folder */
static u32 pick(struct kunit *test, struct refs_dev *dev, struct file *f,
		u32 max, bool folders)
{
	/* room for more than one of each folder: every file */
	struct walk w = { .f = f, .max = max, .one = max <= NFILES,
			  .every = max > NFILES, .folders = folders };
	struct refs_dev *view;

	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &w.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_iter(w.vol, dir_cb, &w), 0);
	refs_volume_close(w.vol);
	refs_dev_put(view);
	return w.n;
}

/* The row with @want's key in @dir of @dev as it is now */
static void row_now(struct kunit *test, struct refs_volume *vol, u64 dir,
		    const struct file *want, struct file *out)
{
	struct walk w = { .vol = vol, .f = out, .max = 1, .want = want,
			  .dir = dir };
	struct refs_object o;
	struct refs_tree t;

	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	t = (struct refs_tree){ .pc = &vol->pc, .cmap = &vol->cmap,
				.root = &o.root, .table_id = dir };
	KUNIT_ASSERT_TRUE(test, refs_tree_iter(&t, row_cb, &w, NULL) >= 0);
	KUNIT_ASSERT_EQ(test, w.n, 1);
}

/* The name row of an ASCII name, for row_now() */
static void name_row(struct file *f, u64 dir, const char *name, u16 sub)
{
	memset(f, 0, sizeof(*f));
	f->dir = dir;
	f->key[0] = NAME_KEY;
	f->key[2] = (u8)sub;
	for (f->klen = 4; *name; f->klen += 2)
		f->key[f->klen] = (u8)*name++;
}

#define NAME(f)		((f)->key + 4)
#define UNITS(f)	((u16)(((f)->klen - 4) / 2))

/* The first @len bytes of the data of @f */
static void content(struct kunit *test, struct refs_volume *vol,
		    const struct file *f, u8 *buf, u32 len)
{
	struct refs_recval rv = { .val = (u8 *)f->rec, .len = f->len,
				  .holder = f->dir };
	struct refs_stream *s;
	u32 done, off = 0;

	KUNIT_ASSERT_EQ(test, refs_record_parse(f->rec, f->len, REFS_REC_FILE,
						&rv.rec), 0);
	KUNIT_ASSERT_EQ(test, refs_stream_open_rec(vol, &rv, REFS_S_DATA_RAW, NULL, 0,
						   &s), 0);
	while (off < len) {
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, off, buf + off,
						       len - off, &done), 0);
		KUNIT_ASSERT_NE(test, done, 0);
		off += done;
	}
	refs_stream_close(s);
}

/* ---- the listing and the strict checker ---- */

struct look {
	struct ws_check c;
	char *text;
};

static void look_at(struct kunit *test, struct refs_dev *dev, struct look *l)
{
	struct refs_dev *view;
	size_t len = 0;
	FILE *f;

	memset(l, 0, sizeof(*l));
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	f = open_memstream(&l->text, &len);
	ws_check_dev(view, f, true, &l->c);
	fclose(f);
	refs_dev_put(view);
	KUNIT_ASSERT_TRUE(test, l->c.listed && l->c.strict_run);
}

/* The length of the entry at @p: up to and with its times, which come last */
static size_t entry_len(const char *p)
{
	const char *end = strstr(p, "}}");

	return end ? (size_t)(end - p) + 2 : strlen(p);
}

/* Entries of the listing that differ; ~0 when one has more of them */
static u32 entries_differ(const char *a, const char *b)
{
	u32 n = 0;

	while (*a && *b) {
		size_t la = entry_len(a), lb = entry_len(b);

		n += la != lb || memcmp(a, b, la);
		a += la;
		b += lb;
	}
	return *a || *b ? ~0U : n;
}

/* The volume of @s against what it was: @n entries differ, no new finding */
static void same_but(struct kunit *test, const struct ws *s,
		     const struct look *before, u32 n)
{
	struct look after;

	look_at(test, s->ov, &after);
	KUNIT_EXPECT_STREQ(test, after.c.first, before->c.first);
	KUNIT_EXPECT_EQ(test, after.c.errors, before->c.errors);
	KUNIT_EXPECT_EQ(test, after.c.warnings, before->c.warnings);
	KUNIT_EXPECT_EQ(test, after.c.read_errors, before->c.read_errors);
	KUNIT_EXPECT_EQ(test, entries_differ(before->text, after.text), n);
	free(after.text);
}

static void start(struct kunit *test, struct ws *s, struct refs_dev *base)
{
	char msg[128] = "";

	memset(s, 0, sizeof(*s));
	KUNIT_ASSERT_EQ(test, ws_start(s, base, 0, msg, sizeof(msg)), 0);
	KUNIT_ASSERT_EQ(test, refs_wdev_nevents(s->rec), 0);
}

static int write_at(struct ws *s, const struct file *f, u64 off, const u8 *b,
		    u32 len, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_write(s->w.tx, &c, f->dir, NAME(f),
						     UNITS(f), off, b, len, now),
			       len);
}

/* ---- overwrite inside the written length ---- */

struct run_find {
	u64 block;
	bool hit;
};

static int run_cb(void *ctx, const struct refs_row *row)
{
	struct run_find *r = ctx;
	u64 at = refs_le64(row->val + REFS_V1X_EXT_BLOCK);

	r->hit |= r->block >= at &&
		  r->block < at + refs_le64(row->val + REFS_V1X_EXT_COUNT);
	return 0;
}

/* Is @block a block of the data of one of the files */
static bool data_of(struct refs_volume *vol, const struct file *f, u32 n,
		    u64 block)
{
	struct run_find r = { .block = block };
	struct data_row d;
	u32 i;

	for (i = 0; i < n && !r.hit; i++) {
		struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
				       .table_id = f[i].dir, .emb = d.val };

		if (!data_row(vol, &f[i], &d))
			return false;
		t.emb_len = d.len;
		if (refs_tree_iter(&t, run_cb, &r, NULL) < 0)
			return false;
	}
	return r.hit;
}

/* Every write is data of the files, or a page the change reaches (FR-025) */
static void writes_allowed(struct kunit *test, const struct ws *s,
			   struct refs_volume *vol, const struct file *f, u32 n)
{
	u32 i, k;

	for (i = 0; i < refs_wdev_nevents(s->rec); i++) {
		const struct refs_wev *ev = refs_wdev_event(s->rec, i);
		const u8 *b;
		u64 tid;
		bool ok;

		if (ev->kind == REFS_WEV_FLUSH ||
		    data_of(vol, f, n, ev->off / BS))
			continue;
		b = refs_wdev_data(s->rec, ev);
		KUNIT_ASSERT_EQ(test, ev->len, BS);
		KUNIT_ASSERT_EQ(test, refs_le64(b), ev->off / BS);
		if (ev->off / BS == vol->sb.ckpt_lcn[0] ||
		    ev->off / BS == vol->sb.ckpt_lcn[1])
			continue;
		tid = refs_le64(b + 0x18);
		ok = tid == 2 || tid == 0x0C || tid == 0x0D;
		for (k = 0; k < n; k++)
			ok |= tid == f[k].dir;
		KUNIT_EXPECT_TRUE(test, ok);
	}
}

/* The record after the change: two times and the archive bit, no other byte */
static void record_same(struct kunit *test, const struct file *was,
			const struct file *is, u64 now)
{
	u8 want[BS];
	u32 attr = refs_le32(was->rec + SI + SI_ATTR) | ATTR_ARCHIVE;

	memcpy(want, was->rec, was->len);
	refs_put_le64(want + SI + SI_WRITE, now);
	refs_put_le64(want + SI + SI_WRITE + 8, now);
	refs_put_le32(want + SI + SI_ATTR, attr);
	KUNIT_EXPECT_EQ(test, is->len, was->len);
	KUNIT_EXPECT_EQ(test, is->flags, was->flags);
	KUNIT_EXPECT_TRUE(test, !memcmp(is->rec, want, was->len));
}

/* The session has written nothing and has nothing to write */
static void untouched(struct kunit *test, struct ws *s)
{
	KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s->rec), 0);
	KUNIT_EXPECT_FALSE(test, s->w.changed);
	KUNIT_EXPECT_FALSE(test, s->w.poisoned);
	KUNIT_EXPECT_EQ(test, refs_wtx_state(s->w.tx), REFS_WTX_OPEN);
	KUNIT_EXPECT_EQ(test, s->w.tx->ndirty, 0);
}

/* The transaction since the last commit has nothing in it */
static void untouched_since(struct kunit *test, struct ws *s)
{
	KUNIT_EXPECT_FALSE(test, s->w.changed);
	KUNIT_EXPECT_FALSE(test, s->w.poisoned);
	KUNIT_EXPECT_EQ(test, refs_wtx_state(s->w.tx), REFS_WTX_OPEN);
	KUNIT_EXPECT_EQ(test, s->w.tx->ndirty, 0);
}

static void w1x_over(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k, j;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct file *f = calloc(NFILES + 1, sizeof(*f));
		u8 *want[NFILES], *got = malloc(MAX_READ);
		struct refs_volume *vol;
		struct look before;
		u32 len[NFILES], n;

		KUNIT_ASSERT_TRUE(test, s && f && got);
		n = pick(test, v[i].dev, f, NFILES, false);
		look_at(test, v[i].dev, &before);
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		start(test, s, v[i].dev);
		KUNIT_ASSERT_TRUE(test, n >= 2);
		for (k = 0; k < n; k++) {
			u64 vdl = f[k].sum.vdl;
			/* a run of clusters, bytes across an edge, the last byte */
			struct { u64 off; u32 len; } w[3] = {
				{ 0, 2 * CS }, { CS - 7, 100 }, { 0, 1 } };

			len[k] = vdl < MAX_READ ? (u32)vdl : MAX_READ;
			want[k] = malloc(len[k]);
			KUNIT_ASSERT_NOT_NULL(test, want[k]);
			content(test, vol, &f[k], want[k], len[k]);
			w[2].off = len[k] - 1;
			for (j = 0; j < 3; j++) {
				if (w[j].off >= len[k])
					continue;
				if (w[j].len > len[k] - w[j].off)
					w[j].len = len[k] - (u32)w[j].off;
				memset(want[k] + w[j].off, 0x30 + 3 * k + j,
				       w[j].len);
				KUNIT_ASSERT_EQ(test, write_at(s, &f[k], w[j].off,
							       want[k] + w[j].off,
							       w[j].len,
							       NOW + 10 * k + j), 0);
			}
			/* two commits: the later files in one */
			if (!k)
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		writes_allowed(test, s, vol, f, n);
		refs_volume_close(vol);

		same_but(test, s, &before, n);
		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		for (k = 0; k < n; k++) {
			row_now(test, vol, f[k].dir, &f[k], &f[NFILES]);
			record_same(test, &f[k], &f[NFILES], NOW + 10 * k + 2);
			content(test, vol, &f[NFILES], got, len[k]);
			KUNIT_EXPECT_TRUE(test, !memcmp(got, want[k], len[k]));
			free(want[k]);
		}
		printf("        # %s: %u files\n", v[i].name, n);
		refs_volume_close(vol);
		free(before.text);
		free(got);
		free(f);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- what is refused, with nothing changed ---- */

static void w1x_over_refused(struct kunit *test)
{
	static const struct {
		u64 dir;
		const char *name;
		u64 off;
		u32 len;
		int ret;
	} c[] = {
		/* grows, and there is no room for it */
		{ 0x600, "alpha.txt", 4 * CS, 1, -ENOSPC },
		{ 0x600, "beta.bin", CS, 1, -ENOSPC },	/* a hole */
		{ 0x600, "beta.bin", CS - 1, 2, -ENOSPC },
		{ 0x600, "integrity.bin", 0, 1, -ENOSPC },	/* a new cluster */
		{ 0x600, "streams.txt", 0, 1, -ENOSPC },	/* empty */
		{ 0x600, "Docs", 0, 1, -EISDIR },
		{ 0x600, "none.txt", 0, 1, -ENOENT },
	};
	struct vol v[MAX_VOLS];
	struct file *f = calloc(1, sizeof(*f));
	u8 b[2] = { 1, 2 };
	u32 nv, i, k;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		for (k = 0; k < ARRAY_SIZE(c); k++) {
			name_row(f, c[k].dir, c[k].name, 1);
			KUNIT_EXPECT_EQ(test, write_at(s, f, c[k].off, b, c[k].len,
						       NOW), c[k].ret);
			untouched(test, s);
		}
		/* the allocated part of a sparse file is written as any other */
		name_row(f, 0x600, "beta.bin", 1);
		KUNIT_EXPECT_EQ(test, write_at(s, f, 2 * CS, b, 2, NOW), 0);
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* Every other operation is still refused, and nothing changes (FR-004) */
static void w1x_others_refused(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	struct file *f = calloc(1, sizeof(*f)), *t = calloc(1, sizeof(*t));
	struct file *d = calloc(1, sizeof(*d)), *n = calloc(1, sizeof(*n));
	u32 nv, i;

	KUNIT_ASSERT_TRUE(test, f && t && d && n);
	refs_wver_test_old = true;
	nv = vols(test, v);
	name_row(f, 0x600, "alpha.txt", 1);
	name_row(t, 0x600, "new.txt", 1);
	name_row(d, 0x701, "Deep", 2);
	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_wns_ctx c;
		struct refs_wtx *tx;
		u8 b[8] = {};

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		refs_wsess_ctx(&s->w, &c);
		tx = s->w.tx;
#define NO(call)	do {						\
		KUNIT_EXPECT_EQ(test, refs_wsess_done(&s->w, call, 0), -EOPNOTSUPP); \
		untouched(test, s);					\
	} while (0)
		/* no fact names holes or named streams of a file with checksums */
		name_row(n, 0x600, "integrity.bin", 1);
		NO(refs_wns_punch(tx, &c, 0x600, NAME(n), UNITS(n), 0, CS, NOW));
		NO(refs_wns_sparse(tx, &c, 0x600, NAME(n), UNITS(n), true, NOW));
		NO(refs_wns_sparse(tx, &c, 0x600, NAME(n), UNITS(n), false, NOW));
		/* checksums on or off (FR-041) */
		NO(refs_wns_integrity(tx, &c, 0x600, NAME(f), UNITS(f), true, NOW));
		NO(refs_wns_integrity(tx, &c, 0x600, NAME(n), UNITS(n), false, NOW));
		NO(refs_wns_stream_write(tx, &c, 0x600, NAME(n), UNITS(n), NAME(t),
					 UNITS(t), b, sizeof(b), NOW));
		NO(refs_wns_stream_delete(tx, &c, 0x600, NAME(n), UNITS(n), NAME(t),
					  UNITS(t), NOW));
		NO(refs_wns_reparse_set(tx, &c, 0x600, NAME(f), UNITS(f), NULL,
					0, NOW));
#undef NO
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s->rec), 0);
		ws_free(s);
		free(s);
	}
	free(f);
	free(t);
	free(n);
	free(d);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- a volume of two versions mixed (FR-004 item 4) ---- */

/*
 * 1.2: the root directory's object value cut to the 24 bytes of 1.1; 1.1:
 * alpha.txt's data row turned into a named stream's (0xB0)
 */
static void mix(struct kunit *test, struct ws *s, bool v11)
{
	struct refs_wtx *tx = s->w.tx;
	int idx = refs_wtx_role(tx, REFS_ROOT_OBJECT);
	struct refs_wtx_tbl tbl = { .table_id = 0x600, .schema = 0x130 };
	struct refs_pageref old, nw;
	struct refs_object o;
	struct refs_wnode n;
	u32 i, k, hit = 0;

	KUNIT_ASSERT_EQ(test, refs_obj_lookup(s->w.vol, 0x600, &o), 0);
	old = o.root;
	if (!v11) {
		KUNIT_ASSERT_EQ(test, refs_wtx_tbl(tx, idx, &tbl), 0);
		old = *refs_wtx_root(tx, idx);
	}
	KUNIT_ASSERT_EQ(test, refs_wtx_load(tx, &tbl, &old, true, &n), 0);
	KUNIT_ASSERT_EQ(test, n.level, 0);
	for (i = 0; i < n.nrows; i++) {
		struct refs_wrow *r = &n.rows[i];

		if (!v11 && refs_le64(r->key + REFS_OBJ_KEY_ID_OFF) == 0x600) {
			r->val_len = 24;
			hit++;
		}
		if (!v11 || refs_le16(r->key) != NAME_KEY || r->key[4] != 'a')
			continue;
		/* the first row of the record: length, then the key at +0x10 */
		for (k = REFS_REC_IHDR_OFF; k < 0x200 && !hit; k += 4)
			if (refs_le32(r->val + k) == 0x80 &&
			    refs_le32(r->val + k - 8) == 0x160) {
				refs_put_le32(r->val + k, 0xB0);
				hit++;
			}
	}
	KUNIT_ASSERT_EQ(test, hit, 1);
	KUNIT_ASSERT_EQ(test, refs_wtx_put(tx, &n, &old, &nw), 0);
	refs_wnode_release(&n);
	KUNIT_ASSERT_EQ(test, v11 ? refs_wtx_obj_root(tx, 0x600, &nw) :
				    refs_wtx_set_root(tx, idx, &nw), 0);
	KUNIT_ASSERT_EQ(test, refs_wsess_done(&s->w, 0, 0), 0);
}

static void w1x_mixed(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f));
	struct vol v[MAX_VOLS];
	u8 b = 1;
	u32 nv, i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	name_row(f, 0x600, "alpha.txt", 1);
	for (i = 0; i < 2; i++) {
		struct ws *s = calloc(1, sizeof(*s)), *t = calloc(1, sizeof(*t));
		struct refs_dev *over;

		KUNIT_ASSERT_TRUE(test, s && t);
		start(test, s, v[i].dev);
		mix(test, s, !i);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &over), 0);
		start(test, t, over);
		KUNIT_EXPECT_EQ(test, write_at(t, f, 0, &b, 1, NOW), -EROFS);
		/* the writer has stopped: later changes too, reading goes on */
		KUNIT_EXPECT_TRUE(test, t->w.poisoned);
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&t->w), -EROFS);
		ws_finish(t);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(t->rec), 0);
		ws_free(t);
		free(t);
		refs_dev_put(over);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- a file whose cluster is marked free (FR-051) ---- */

static void w1x_over_free(struct kunit *test)
{
	struct file *f = calloc(2, sizeof(*f));
	struct vol v[MAX_VOLS];
	u8 b = 1;
	u32 nv, i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	name_row(&f[0], 0x600, "alpha.txt", 1);
	name_row(&f[1], 0x701, "note.txt", 1);
	for (i = 0; i < 2; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_w1x_arow *r;
		struct look before;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		KUNIT_ASSERT_EQ(test, write_at(s, &f[1], 0, &b, 1, NOW), 0);
		/* alpha.txt lies in cluster 0x80 */
		r = &s->w.al1->tab[REFS_W1X_0D].rows[0];
		KUNIT_ASSERT_TRUE(test, r->bm[0x10] & 1);
		r->bm[0x10] &= ~1;
		KUNIT_EXPECT_EQ(test, write_at(s, &f[0], 0, &b, 1, NOW), -EROFS);
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), -EROFS);
		r->bm[0x10] |= 1;
		/* the change before it is kept, alpha.txt is untouched */
		KUNIT_EXPECT_FALSE(test, s->w.poisoned);
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		same_but(test, s, &before, 1);
		free(before.text);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static int set_times(struct ws *s, const struct file *f, const u64 *t, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_settimes(s->w.tx, &c, f->dir,
							NAME(f), UNITS(f), &t[0],
							&t[1], &t[2], now), 0);
}

static int set_attr(struct ws *s, const struct file *f, u32 attr, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_setattr(s->w.tx, &c, f->dir,
						       NAME(f), UNITS(f), attr,
						       now), 0);
}

/* ---- a cut at every write ---- */

/*
 * The builder's volumes: a file, a commit, another file and the attributes of
 * the folder it is in, a commit. In every state the strict checker is content
 * and only these three may differ: the data of an
 * overwrite is new or old, as after a power cut on Windows, the metadata is
 * of one checkpoint.
 */
static void w1x_over_cuts(struct kunit *test)
{
	static const struct { int loss; u32 sector; } how[] = {
		{ WS_LOSS_NONE, 0 }, { WS_LOSS_DROP, 0 },
		{ WS_LOSS_TEAR, 512 }, { WS_LOSS_TEAR, 4096 } };
	struct file *f = calloc(3, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, h, states = 0;
	u8 *b = malloc(CS);

	KUNIT_ASSERT_TRUE(test, f && b);
	memset(b, 0x5C, CS);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	name_row(&f[0], 0x600, "alpha.txt", 1);
	name_row(&f[1], 0x701, "note.txt", 1);
	name_row(&f[2], 0x600, "Docs", 2);
	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, l;
		struct refs_dev *cut;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		KUNIT_ASSERT_EQ(test, write_at(s, &f[0], 100, b, 40000, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_ASSERT_EQ(test, write_at(s, &f[1], 0, b, 5000, NOW), 0);
		KUNIT_ASSERT_EQ(test, set_attr(s, &f[2], 0x2, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		for (k = 0; k <= refs_wdev_nevents(s->rec); k++) {
			for (h = 0; h < ARRAY_SIZE(how); h++) {
				KUNIT_ASSERT_EQ(test, ws_cut(s->rec, v[i].dev, k,
							     k + 1, how[h].loss,
							     how[h].sector,
							     &cut), 0);
				look_at(test, cut, &l);
				KUNIT_EXPECT_STREQ(test, l.c.first, "");
				KUNIT_EXPECT_EQ(test, l.c.errors, 0);
				KUNIT_EXPECT_EQ(test, l.c.read_errors, 0);
				KUNIT_EXPECT_TRUE(test, entries_differ(before.text,
								       l.text) <= 3);
				free(l.text);
				refs_dev_put(cut);
				states++;
			}
		}
		free(before.text);
		ws_free(s);
		free(s);
	}
	printf("        # %u states\n", states);
	free(b);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- times and attributes (T047) ---- */

/* The standard information of @rec with times @t, change @now, bits @attr */
static void si_want(u8 *rec, const u64 *t, u64 now, u32 attr)
{
	refs_put_le64(rec + SI, t[0]);
	refs_put_le64(rec + SI + 8, t[1]);
	refs_put_le64(rec + SI + 0x10, now);
	refs_put_le64(rec + SI + 0x18, t[2]);
	refs_put_le32(rec + SI + SI_ATTR, attr);
}

/* The key of a folder's own row */
static void own_key(struct file *f, u64 dir)
{
	memset(f, 0, sizeof(*f));
	f->dir = dir;
	f->key[0] = 0x10;
	f->klen = 4;
}

/*
 * Files and folders: the times, then the attributes; every other byte of the
 * record (the 0x38 attribute with its older copies among them, F-V1X-060) and
 * of the folder's row in its parent stays, the parent's times too
 */
static void w1x_setinfo(struct kunit *test)
{
	static const u64 t[3] = { NOW - 30, NOW - 20, NOW - 10 };
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct file *f = calloc(2 * NFILES, sizeof(*f));
		struct file *own = calloc(NFILES, sizeof(*own));
		struct file *is = calloc(1, sizeof(*is));
		struct refs_volume *vol;
		struct look before;
		u32 nf, n, bits;

		KUNIT_ASSERT_TRUE(test, s && f && own && is);
		nf = pick(test, v[i].dev, f, NFILES, false);
		n = nf + pick(test, v[i].dev, f + nf, NFILES, true);
		look_at(test, v[i].dev, &before);
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		start(test, s, v[i].dev);
		for (k = 0; k < n; k++) {
			bool dir = k >= nf;
			u64 sub = dir ? refs_le64(f[k].rec) : 0;
			int ret;

			/* before the first change: refused, nothing written */
			if (!k) {
				KUNIT_EXPECT_EQ(test, set_attr(s, &f[k], 0x80000, NOW),
						-EINVAL);
				KUNIT_EXPECT_EQ(test, set_attr(s, &f[k], 0x100001, NOW),
						-EINVAL);
				untouched(test, s);
			}
			if (dir) {
				own_key(&own[k - nf], sub);
				row_now(test, vol, sub, &own[k - nf], is);
				own[k - nf] = *is;
			}
			ret = set_times(s, &f[k], t, NOW + k);
			KUNIT_ASSERT_EQ(test, ret, 0);
			/* 0x200 is not a bit to set, 0x100 for files only */
			KUNIT_ASSERT_EQ(test, set_attr(s, &f[k], dir ? 0x203 : 0x303,
						       NOW + 100 + k), 0);
			if (k == 1)
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		for (k = 0, bits = 0; k < n; k++) {
			u32 old, set;

			bits++;
			row_now(test, vol, f[k].dir, &f[k], is);
			KUNIT_EXPECT_EQ(test, is->flags, f[k].flags);
			KUNIT_EXPECT_EQ(test, is->len, f[k].len);
			if (k < nf) {
				old = refs_le32(f[k].rec + SI + SI_ATTR);
				si_want(f[k].rec, t, NOW + 100 + k,
					(old & ~0x23123U) | 0x103);
				KUNIT_EXPECT_TRUE(test, !memcmp(is->rec, f[k].rec,
								f[k].len));
				continue;
			}
			/* the row in the parent: bit 0x10 stays as it is */
			old = refs_le32(f[k].rec + REF_ATTR);
			set = (old & ~0x23023U) | 3;
			KUNIT_EXPECT_TRUE(test, old & 0x10000000);
			refs_put_le64(f[k].rec + REF_TIMES, t[0]);
			refs_put_le64(f[k].rec + REF_TIMES + 8, t[1]);
			refs_put_le64(f[k].rec + REF_TIMES + 0x10, NOW + 100 + k);
			refs_put_le64(f[k].rec + REF_TIMES + 0x18, t[2]);
			refs_put_le32(f[k].rec + REF_ATTR, set);
			KUNIT_EXPECT_TRUE(test, !memcmp(is->rec, f[k].rec, f[k].len));
			/* its own record */
			own_key(is, own[k - nf].dir);
			row_now(test, vol, own[k - nf].dir, &own[k - nf], is);
			old = refs_le32(own[k - nf].rec + SI + SI_ATTR);
			si_want(own[k - nf].rec, t, NOW + 100 + k,
				(old & ~0x23023U) | 3);
			KUNIT_EXPECT_EQ(test, is->flags, own[k - nf].flags);
			KUNIT_EXPECT_EQ(test, is->len, own[k - nf].len);
			KUNIT_EXPECT_TRUE(test, !memcmp(is->rec, own[k - nf].rec,
							is->len));
		}
		KUNIT_EXPECT_TRUE(test, bits >= 3);
		same_but(test, s, &before, bits);
		printf("        # %s: %u files and folders\n", v[i].name, bits);
		refs_volume_close(vol);
		free(before.text);
		free(is);
		free(own);
		free(f);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A file with attribute 0x1: no data, no times; the bit can be cleared */
static void w1x_readonly(struct kunit *test)
{
	struct ws_op at = { .kind = WS_ATTRIB, .path = "/alpha.txt", .a = 0x21,
			    .via = -1 };
	struct ws_op tm = { .kind = WS_SETTIME, .path = "/alpha.txt",
			    .a = 1700000000000000000ULL,
			    .b = 1700000000000000000ULL, .via = -1 };
	struct ws_op wr = { .kind = WS_WRITE, .path = "/alpha.txt", .a = 0,
			    .b = 10, .seed = "1", .via = -1 };
	struct ws_op dir = { .kind = WS_ATTRIB, .path = "/Docs", .a = 0x1,
			     .via = -1 };
	struct vol v[MAX_VOLS];
	u32 nv, i;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_record rec = {};
		struct refs_wns_ctx c;
		struct look before;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		s->content = ws_lab_bytes;
		KUNIT_EXPECT_EQ(test, ws_do(s, &at), 0);
		KUNIT_EXPECT_EQ(test, ws_do(s, &tm), -EPERM);
		KUNIT_EXPECT_EQ(test, ws_do(s, &wr), -EPERM);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, ws_do(s, &tm), -EPERM);
		at.a = 0x20;
		KUNIT_EXPECT_EQ(test, ws_do(s, &at), 0);
		at.a = 0x21;
		KUNIT_EXPECT_EQ(test, ws_do(s, &tm), 0);
		KUNIT_EXPECT_EQ(test, ws_do(s, &dir), 0);
		/* the folder as the open transaction has it */
		refs_wsess_ctx(&s->w, &c);
		KUNIT_EXPECT_EQ(test, refs_wns_stat_dir(s->w.tx, &c, 0x701, &rec),
				0);
		KUNIT_EXPECT_EQ(test, rec.attributes & 0x1, 1);
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		same_but(test, s, &before, 2);
		free(before.text);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * With a change journal the record @is says which record of it was the last
 * (F-V1X-046 (a)); w1x_journal() checks which, so here @want takes the two words
 */
static void journal_words(struct kunit *test, const struct ws *s, u8 *want, const u8 *is)
{
	if (!s->w.usn)
		return;
	KUNIT_EXPECT_EQ(test, refs_le64(is + SI + 0x58), s->w.usn->journal_id);
	memcpy(want + SI + 0x50, is + SI + 0x50, 0x10);
}

/* ---- new files (slice 3) ---- */

/*
 * The empty files of a volume against the record this writer makes of their
 * folder, number and security reference; the times, the attributes and the
 * journal's words are theirs (F-V1X-046 (a), T050)
 */
static void w1x_rec_windows(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k, j, len;

	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct walk w = { .max = 1024, .empty = true };
		struct file *f = calloc(w.max + 1, sizeof(*f));
		struct refs_wrec_new in = {};
		u8 want[REFS_WREC_MAX];
		u32 same = 0, sums = 0;

		KUNIT_ASSERT_NOT_NULL(test, f);
		w.f = f;
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &w.vol), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_iter(w.vol, dir_cb, &w), 0);
		for (k = 0; k < w.n; k++) {
			const u8 *si = f[k].rec + SI;

			in.holder = refs_le64(si + 0x28);
			in.number = refs_le64(si + 0x30);
			in.sd_hash = refs_le32(si + 0x38);
			in.sd_index = refs_le32(si + 0x3C);
			in.parent_attr = refs_le32(si + SI_ATTR) & ATTR_INTEG;
			sums += !!in.parent_attr;
			KUNIT_ASSERT_EQ(test, refs_w1x_rec_file(w.vol->pc.v, &in, want,
								sizeof(want), &len), 0);
			memcpy(want + SI, si, 0x24);
			memcpy(want + SI + 0x50, si + 0x50, 0x10);
			for (j = 0; j < len && want[j] == f[k].rec[j]; j++)
				;
			if (j < len)
				printf("        # %s: file %llu of %#llx differs at %#x\n",
				       v[i].name, (unsigned long long)in.number,
				       (unsigned long long)in.holder, j);
			same += j == len;
		}
		/* the data attribute and the second root go through the rows */
		KUNIT_EXPECT_EQ(test, same, w.n);
		printf("        # %s: %u empty files, %u with checksums\n", v[i].name, w.n,
		       sums);
		refs_volume_close(w.vol);
		free(f);
	}
	vols_put(v, nv);
}

/* ---- separators of names (T129) ---- */

#define MAX_NAMES	2048

/* The word at +0x14 of the root page of folder @dir, and its attributes */
static u32 root_word(struct kunit *test, struct refs_volume *vol, u64 dir)
{
	struct refs_object o;
	u8 *b = malloc(BS);
	u32 word;

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(vol->pc.dev, o.root.lcn[0] * BS, b, BS), 0);
	word = refs_le32(b + 0x30 + 0x14);
	free(b);
	return word;
}

/*
 * The folders with integrity: the word in their root page, not in their record,
 * the attribute in three places, and the record that is built for them is
 * theirs but for times and the next number (F-V1X-052 (a))
 */
static void w1x_rec_folders(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k, j, len;

	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct walk w = { .max = 1024, .folders = true };
		struct file *f = calloc(w.max + 1, sizeof(*f));
		struct file *own = calloc(2, sizeof(*own));
		struct refs_wrec_new in = {};
		u8 want[REFS_WREC_MAX];
		u32 same = 0, sums = 0, made = 0;

		KUNIT_ASSERT_TRUE(test, f && own);
		w.f = f;
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &w.vol), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_iter(w.vol, dir_cb, &w), 0);
		for (k = 0; k < w.n; k++) {
			const u8 *si = own->rec + SI;
			u32 attr = refs_le32(f[k].rec + REF_ATTR);

			in.holder = refs_le64(f[k].rec);
			/* a new version of the lab's system folder, too large */
			if (in.holder < 0x701)
				continue;
			own_key(&own[1], in.holder);
			row_now(test, w.vol, in.holder, &own[1], own);
			KUNIT_EXPECT_EQ(test, root_word(test, w.vol, in.holder),
					attr & ATTR_INTEG ? 0x20002U : 2U);
			KUNIT_EXPECT_EQ(test, refs_le32(own->rec + 0x14), 2U);
			if (!(attr & ATTR_INTEG))
				continue;
			sums++;
			in.parent = f[k].dir;
			in.parent_attr = attr;
			in.name = f[k].key + 4;
			in.name_units = (f[k].klen - 4) / 2;
			in.time = 1;
			in.sd_hash = refs_le32(si + 0x38);
			in.sd_index = refs_le32(si + 0x3C);
			KUNIT_ASSERT_EQ(test, refs_w1x_rec_dir(w.vol->pc.v, &in, want,
							       sizeof(want), &len), 0);
			memcpy(want + SI, si, 0x20);
			memcpy(want + SI + 0x50, si + 0x50, 0x20);
			memcpy(want + 0x1A8 + 0x1C, own->rec + 0x1A8 + 0x1C, 0x20);
			/* bytes Windows leaves as they were (F-V1X-050) */
			memcpy(want + 0x1A8 + 0x57, own->rec + 0x1A8 + 0x57, 3);
			/* after a change the directory bit is the plain one */
			KUNIT_EXPECT_EQ(test, attr & ~0x10U, 0x10000000U | ATTR_INTEG);
			if (refs_le32(si + SI_ATTR) == (0x10U | ATTR_INTEG))
				refs_put_le32(want + SI + SI_ATTR, 0x10U | ATTR_INTEG);
			/* where it was switched on the older copy is without it */
			if (refs_le32(own->rec + 0x1A8 + 0x4C) == 0x10000000U)
				refs_put_le32(want + 0x1A8 + 0x4C, 0x10000000U);
			else
				made++;
			for (j = 0; j < len && want[j] == own->rec[j]; j++)
				;
			if (j < len)
				printf("        # %s: folder %#llx differs at %#x\n",
				       v[i].name, (unsigned long long)in.holder, j);
			same += j == len;
		}
		KUNIT_EXPECT_EQ(test, same, sums);
		printf("        # %s: %u folders, %u with integrity, %u of them made so\n",
		       v[i].name, w.n, sums, made);
		refs_volume_close(w.vol);
		free(own);
		free(f);
	}
	vols_put(v, nv);
}

struct names {
	u8 (*key)[4 + 2 * 255];
	u16 *klen;
	u32 n;
	u32 max;
};

static void names_init(struct kunit *test, struct names *l)
{
	l->max = MAX_NAMES;
	l->n = 0;
	l->key = calloc(l->max, sizeof(*l->key));
	l->klen = calloc(l->max, sizeof(*l->klen));
	KUNIT_ASSERT_TRUE(test, l->key && l->klen);
}

static void names_put(struct names *l)
{
	free(l->key);
	free(l->klen);
}

static int names_add(struct names *l, const u8 *key, u16 klen)
{
	if (klen < 4 || refs_le16(key) != NAME_KEY || klen > sizeof(*l->key))
		return 0;
	if (l->n == l->max)
		return -E2BIG;
	memcpy(l->key[l->n], key, klen);
	l->klen[l->n++] = klen;
	return 0;
}

static int names_row(void *ctx, const struct refs_row *row)
{
	return names_add(ctx, row->key, row->key_len);
}

/* The page of @t at @ref, and all names in the inner rows below it */
static int seps_of(const struct refs_tree *t, const struct refs_pageref *ref,
		   bool root, struct names *l)
{
	struct refs_page *pg;
	struct refs_row row;
	u32 i;
	int ret = refs_page_read(t->pc, t->cmap, ref, t->table_id,
				 root ? REFS_PAGE_ROOT : 0, &pg);

	for (i = 0; !ret && pg->level && i < pg->nrows; i++) {
		struct refs_pageref sub;

		refs_page_row(pg, i, &row);
		if (i + 1 < pg->nrows)
			ret = names_add(l, row.key, row.key_len);
		if (!ret)
			ret = refs_pageref_parse(row.val, row.val_len,
						 REFS_V1X_REF_SIZE, 0, &sub);
		if (!ret)
			ret = seps_of(t, &sub, false, l);
	}
	if (ret <= 0)
		refs_page_put(pg);
	return ret;
}

/*
 * How Server 2012 looks a name up (F-V1X-057 (c)): without case at every
 * level, and left of a separator that is equal
 */
static bool find_2012(const struct refs_tree *t, const u8 *key, u16 klen)
{
	struct refs_pageref ref = *t->root;
	bool root = true, hit = false, inner = true;
	struct refs_page *pg;
	struct refs_row row;
	u32 i;
	int c;

	while (inner) {
		if (refs_page_read(t->pc, t->cmap, &ref, t->table_id,
				   root ? REFS_PAGE_ROOT : 0, &pg))
			return false;
		root = false;
		inner = pg->level;
		memset(&row, 0, sizeof(row));
		for (i = 0; i < pg->nrows; i++) {
			refs_page_row(pg, i, &row);
			if (inner && i + 1 == pg->nrows)
				break;
			if (refs_ns_cmp_of(REFS_WVER_11, true)(t->cmp_ctx, key, klen,
							       row.key, row.key_len,
							       &c))
				c = 1;
			if (c < 0 && !inner)
				break;
			hit |= !c && !inner;
			if (c <= 0)
				break;
		}
		if (inner && refs_pageref_parse(row.val, row.val_len,
						REFS_V1X_REF_SIZE, 0, &ref))
			inner = false;
		refs_page_put(pg);
	}
	return hit;
}

/* The table of folder @dir of an open volume */
static void dir_table(struct kunit *test, struct refs_volume *vol, u64 dir,
		      struct refs_object *o, const u16 *upcase,
		      struct refs_tree *t)
{
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, o), 0);
	*t = (struct refs_tree){ .pc = &vol->pc, .cmap = &vol->cmap,
				 .root = &o->root, .table_id = dir,
				 .cmp = refs_ns_cmp_of(REFS_WVER_11, false),
				 .cmp_ctx = upcase };
}

/* Names of @dir that Server 2012 does not find; this reader finds them all */
static u32 missed_2012(struct kunit *test, struct refs_volume *vol, u64 dir,
		       const u16 *upcase, struct names *l)
{
	struct refs_object o;
	struct refs_tree t;
	u32 i, n = 0;

	dir_table(test, vol, dir, &o, upcase, &t);
	l->n = 0;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, names_row, l, NULL), 0);
	for (i = 0; i < l->n; i++) {
		struct names one = { .key = l->key + l->n, .klen = l->klen + l->n,
				     .max = 1 };

		n += !find_2012(&t, l->key[i], l->klen[i]);
		KUNIT_ASSERT_TRUE(test, l->n < l->max);
		KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, l->key[i], l->klen[i],
						       names_row, &one, NULL), 0);
		KUNIT_EXPECT_EQ(test, one.n, 1);
	}
	return n;
}

/*
 * One row of the table of folder @dir goes, comes with value @val, or with
 * @set has that value from now on
 */
static int row_do(struct ws *s, u64 dir, const u8 *key, u16 klen,
		  const u8 *val, u32 vlen, bool set, u16 flags)
{
	struct refs_wtx *tx = s->w.tx;
	const struct refs_wpolicy *pol;
	struct refs_wtx_tbl tbl = { .table_id = dir, .schema = 0x130 };
	struct refs_wtree_tx ctx;
	struct refs_wns_ctx c;
	struct refs_object o;
	struct refs_wtree wt;
	struct refs_tree t;
	u8 okey[REFS_OBJ_KEY_LEN], oval[256];
	struct refs_row row = { .key = okey, .key_len = sizeof(okey), .val = oval };
	int ret;

	refs_wsess_ctx(&s->w, &c);
	tbl.cmp = refs_ns_cmp_of(REFS_WVER_11, false);
	tbl.cmp_ctx = c.upcase;
	if (dir == 0x530) {
		tbl.schema = 0x140;
		tbl.cmp = refs_wsd_key_cmp;
	}
	refs_wobj_key(okey, dir);
	ret = refs_wobj_get(tx, dir, oval, sizeof(oval), &row.val_len, NULL);
	if (!ret)
		ret = refs_obj_parse(&row, 0, &o);
	if (!ret)
		ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
	if (!ret)
		ret = refs_wobj_tree_open(tx, &tbl, tx->cmap, &o.root, pol, &t,
					  &wt, &ctx, c.upcase);
	if (ret)
		return ret;
	ret = set ? refs_wtree_update(&wt, key, klen, val, vlen, flags) :
	      val ? refs_wtree_insert(&wt, key, klen, val, vlen, flags) :
		    refs_wtree_delete(&wt, key, klen);
	if (!ret)
		ret = refs_wtree_store_obj(&wt, dir);
	refs_wtree_close(&wt);
	return refs_wsess_done(&s->w, ret, 0);
}

static int row_edit(struct ws *s, u64 dir, const u8 *key, u16 klen,
		    const u8 *val, u32 vlen)
{
	return row_do(s, dir, key, klen, val, vlen, false, dir == 0x530 ? 0 : 8);
}

/* @key with the case of its ASCII letters turned; false when it has none */
static bool turn_case(u8 *key, u16 klen)
{
	bool hit = false;
	u16 i;

	for (i = 4; i < klen; i += 2)
		if (!key[i + 1] && ((key[i] | 0x20) >= 'a' && (key[i] | 0x20) <= 'z')) {
			key[i] ^= 0x20;
			hit = true;
		}
	return hit;
}

/*
 * What Windows left: on 1.1 its own made-up separators hide names from it
 * (F-V1X-057 (c)); this reader finds every name (FR-015). The Windows
 * captures with such folders are EXP-919 and EXP-923.
 */
static void w1x_sep_windows(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	struct names l;
	u32 nv, i;

	names_init(test, &l);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_wns_ctx c;
		u64 dir;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		refs_wsess_ctx(&s->w, &c);
		for (dir = 0x701; dir < 0x710; dir++) {
			struct refs_object o;
			u32 miss;

			if (refs_obj_lookup(s->w.vol, dir, &o))
				continue;
			miss = missed_2012(test, s->w.vol, dir, c.upcase, &l);
			if (miss)
				printf("        # %s: folder %#llx, 2012 misses %u of %u\n",
				       v[i].name, (unsigned long long)dir, miss, l.n);
		}
		ws_finish(s);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	names_put(&l);
	refs_wver_test_old = false;
}

/*
 * A folder of several pages; then for every separator a name that equals it
 * but for case, after the separator's own name went: it goes left of the
 * separator, which takes its spelling, and both servers find it (FR-016)
 */
static void w1x_sep_new(struct kunit *test)
{
	struct refs_wrec_new in = { .time = NOW, .sd_hash = 0xF666B620, .sd_index = 1 };
	struct vol v[MAX_VOLS];
	struct names l, seps;
	u32 nv, i, j, k, len, was, turned, miss;
	u8 rec[REFS_WREC_MAX];
	u16 *up = malloc(65536 * sizeof(*up));

	KUNIT_ASSERT_NOT_NULL(test, up);
	names_init(test, &l);
	names_init(test, &seps);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct file *f = calloc(1, sizeof(*f));
		struct refs_wns_ctx c;
		struct refs_volume *vol;
		struct refs_object o;
		struct refs_tree t;
		int ret = 0;

		KUNIT_ASSERT_TRUE(test, s && f);
		start(test, s, v[i].dev);
		refs_wsess_ctx(&s->w, &c);
		memcpy(up, c.upcase, 65536 * sizeof(*up));
		in.holder = 0x701;
		was = 0;
		if (!refs_obj_lookup(s->w.vol, in.holder, &o))
			was = missed_2012(test, s->w.vol, in.holder, up, &l);
		/* 200 new names among the old, in mixed order and case */
		for (k = 0; k < 200; k++) {
			char name[16];

			snprintf(name, sizeof(name), "n%03u%c%c", k * 77 % 200,
				 k & 1 ? 'q' : 'Q', k & 2 ? 'x' : 'X');
			name_row(f, in.holder, name, 1);
			in.number = 0x10000 + k;
			KUNIT_ASSERT_EQ(test, refs_w1x_rec_file(s->w.tx->pc->v, &in, rec,
								sizeof(rec), &len), 0);
			ret = row_edit(s, in.holder, f->key, f->klen, rec, len);
			KUNIT_ASSERT_EQ(test, ret, 0);
			if (k % 60 == 59)
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		KUNIT_EXPECT_EQ(test, missed_2012(test, vol, in.holder, up, &l), was);
		dir_table(test, vol, in.holder, &o, up, &t);
		seps.n = 0;
		KUNIT_ASSERT_EQ(test, seps_of(&t, &o.root, true, &seps), 0);
		KUNIT_ASSERT_TRUE(test, seps.n >= 10);
		refs_volume_close(vol);
		for (k = 0, turned = 0; k < seps.n; k++) {
			u8 *key = seps.key[k];
			u16 kl = seps.klen[k];

			/* a made-up one that equals a name but for case: EEXIST */
			for (j = 0; j < l.n; j++)
				if (l.klen[j] == kl && memcmp(l.key[j] + 4, key + 4, kl - 4) &&
				    refs_name_eq_nocase(up, l.key[j] + 4, (kl - 4) / 2,
							key + 4, (kl - 4) / 2))
					break;
			if (j < l.n)
				continue;
			ret = row_edit(s, in.holder, key, kl, NULL, 0);

			/* a separator made of no name is one of Windows' */
			KUNIT_ASSERT_TRUE(test, !ret || (ret == -ENOENT && !v[i].built));
			if (!turn_case(key, kl))
				continue;
			KUNIT_ASSERT_EQ(test, row_edit(s, in.holder, key, kl, rec, len),
					0);
			turned++;
		}
		KUNIT_EXPECT_TRUE(test, turned >= 10);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		miss = missed_2012(test, vol, in.holder, up, &l);
		KUNIT_EXPECT_TRUE(test, miss <= was);
		/* the separators have the new spelling */
		dir_table(test, vol, in.holder, &o, up, &t);
		l.n = 0;
		KUNIT_ASSERT_EQ(test, seps_of(&t, &o.root, true, &l), 0);
		/*
		 * The name goes to the page left of its separator, which splits
		 * when Windows left it full: more separators, of our own form
		 */
		for (k = 0, j = 0; j < l.n; j++) {
			struct names one = { .key = l.key + l.n, .klen = l.klen + l.n,
					     .max = 1 };

			if (k < seps.n && l.klen[j] == seps.klen[k] &&
			    !memcmp(l.key[j], seps.key[k], l.klen[j])) {
				k++;
				continue;
			}
			KUNIT_ASSERT_TRUE(test, l.n < l.max);
			KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, l.key[j], l.klen[j],
							       names_row, &one, NULL), 0);
			KUNIT_ASSERT_EQ(test, one.n, 1);
			KUNIT_EXPECT_TRUE(test, one.klen[0] == l.klen[j] &&
					  !memcmp(one.key[0], l.key[j], l.klen[j]));
		}
		KUNIT_EXPECT_EQ(test, k, seps.n);
		KUNIT_EXPECT_TRUE(test, l.n == seps.n || !v[i].built);
		printf("        # %s: %u separators, %u more, %u turned, ",
		       v[i].name, seps.n, l.n - seps.n, turned);
		printf("Server 2012 misses %u, before %u\n", miss, was);
		refs_volume_close(vol);
		free(f);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	free(up);
	names_put(&seps);
	names_put(&l);
	refs_wver_test_old = false;
}

/* ---- security of new objects (T053, T112) ---- */

struct sds {
	u8 vkey;
	u32 n;
	u32 bad;
	u8 last[REFS_WSD_KEY_LEN];
	u32 hash[64];
	u32 len[64];
	u8 *sd[64];
};

/* A row of object 0x530: key, value, hash and order (F-V1X-054 (c)) */
static int sd_row(void *ctx, const struct refs_row *row)
{
	struct sds *l = ctx;
	const u8 *v = row->val;
	u32 len = row->val_len - REFS_WSD_ROW_HDR, index = 1;
	int c = -1;

	if (l->n == ARRAY_SIZE(l->hash))
		return REFS_ITER_STOP;
	l->hash[l->n] = refs_wsd_hash_ver(v + REFS_WSD_ROW_HDR, len, l->vkey);
	while (index <= l->n && l->hash[l->n - index] == l->hash[l->n])
		index++;
	l->bad += refs_le32(v) != l->hash[l->n] || refs_le32(v + 4) != index ||
		  refs_le32(v + 8) != row->val_len || row->flags & ~2 ||
		  refs_le32(row->key) != row->val_len || refs_le32(row->key + 4) ||
		  refs_le32(row->key + 8) != index ||
		  refs_le32(row->key + 12) != l->hash[l->n];
	if (l->n && refs_wsd_key_cmp(NULL, l->last, sizeof(l->last), row->key,
				     row->key_len, &c))
		return -EINVAL;
	l->bad += c >= 0;
	memcpy(l->last, row->key, sizeof(l->last));
	l->len[l->n] = len;
	l->sd[l->n] = malloc(len);
	memcpy(l->sd[l->n++], v + REFS_WSD_ROW_HDR, len);
	return 0;
}

static void sds_get(struct kunit *test, struct refs_volume *vol, struct sds *l)
{
	struct refs_object o;
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .root = &o.root, .table_id = 0x530 };

	memset(l, 0, sizeof(*l));
	l->vkey = refs_wver_key(&vol->vbr);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x530, &o), 0);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, sd_row, l, NULL), 0);
	KUNIT_EXPECT_TRUE(test, l->n >= 1);
	KUNIT_EXPECT_EQ(test, l->bad, 0);
}

static void sds_put(struct sds *l)
{
	while (l->n)
		free(l->sd[--l->n]);
}

static int sds_find(const struct sds *l, u32 hash)
{
	u32 i;

	for (i = 0; i < l->n; i++)
		if (l->hash[i] == hash)
			return (int)i;
	return -1;
}

/*
 * Every descriptor of the volumes; and the default ones of Windows: what a
 * new file and a new folder inherit from the default descriptor of folders is
 * byte for byte the default pair (FR-045)
 */
static void w1x_sd_windows(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	struct refs_volume *vol;
	u32 nv, i, len, pairs = 0;
	struct sds l;
	int dir;

	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		int from;

		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		sds_get(test, vol, &l);
		from = sds_find(&l, refs_wsd_default_1x(l.vkey, true));
		KUNIT_EXPECT_TRUE(test, v[i].built == (from < 0));
		for (dir = 0; dir < 2 && from >= 0; dir++) {
			int to = sds_find(&l, refs_wsd_default_1x(l.vkey, dir));
			const u8 *group;
			u8 sd[512];

			KUNIT_ASSERT_TRUE(test, to >= 0);
			KUNIT_ASSERT_EQ(test, refs_wsd_group(l.sd[from], l.len[from],
							     &group), 0);
			KUNIT_ASSERT_EQ(test, refs_wsd_inherit(l.sd[from], l.len[from],
							       dir, refs_wsd_sid_admins,
							       group, sd, sizeof(sd),
							       &len), 0);
			KUNIT_EXPECT_EQ(test, len, l.len[to]);
			KUNIT_EXPECT_TRUE(test, !memcmp(sd, l.sd[to], len));
			pairs++;
		}
		sds_put(&l);
		refs_volume_close(vol);
	}
	printf("        # %u default descriptors computed\n", pairs);
	vols_put(v, nv);
}

/* The security reference in a record */
static u64 sec_of(const struct file *f)
{
	return refs_le64(f->rec + SI + 0x38);
}

static int sd_pick(struct ws *s, u64 parent, bool dir, u64 *ref)
{
	struct refs_wns_ctx c;
	u32 h = 0, x = 0;
	int ret;

	refs_wsess_ctx(&s->w, &c);
	ret = refs_wns_sd_pick(s->w.tx, &c, parent, dir, &h, &x);
	*ref = (u64)x << 32 | h;
	return ret;
}

/* The row of @f in the table of its folder with another security reference */
static void sec_put(struct kunit *test, struct ws *s, struct file *f, u64 ref)
{
	refs_put_le64(f->rec + SI + 0x38, ref);
	KUNIT_ASSERT_EQ(test, row_edit(s, f->dir, f->key, f->klen, NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, row_edit(s, f->dir, f->key, f->klen, f->rec, f->len), 0);
}

/*
 * The reference a new object gets: the default one when the folder has the
 * default descriptor and the table its row, else a sibling's, else that of
 * another folder's entry; never one without a row (FR-045)
 */
static void w1x_sd_pick(struct kunit *test)
{
	struct file *own = calloc(1, sizeof(*own)), *note = calloc(1, sizeof(*note));
	struct file *key = calloc(1, sizeof(*key));
	struct vol v[MAX_VOLS];
	u32 nv, i;
	u64 ref;

	KUNIT_ASSERT_TRUE(test, own && note && key);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		u8 vkey;
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_volume *vol;

		KUNIT_ASSERT_NOT_NULL(test, s);
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		vkey = refs_wver_key(&vol->vbr);
		start(test, s, v[i].dev);
		if (!v[i].built) {
			/* folder 0x701 of Windows' own volumes: the default pair */
			own_key(key, 0x701);
			row_now(test, vol, 0x701, key, own);
			KUNIT_ASSERT_EQ(test, sec_of(own),
					1ULL << 32 | refs_wsd_default_1x(vkey, true));
			KUNIT_EXPECT_EQ(test, sd_pick(s, 0x701, false, &ref), 0);
			KUNIT_EXPECT_EQ(test, ref,
					1ULL << 32 | refs_wsd_default_1x(vkey, false));
			KUNIT_EXPECT_EQ(test, sd_pick(s, 0x701, true, &ref), 0);
			KUNIT_EXPECT_EQ(test, ref, sec_of(own));
			goto done;
		}
		own_key(key, 0x701);
		row_now(test, vol, 0x701, key, own);
		name_row(key, 0x701, "note.txt", 1);
		row_now(test, vol, 0x701, key, note);
		/* siblings: a file, and a folder by its own record */
		KUNIT_EXPECT_EQ(test, sd_pick(s, 0x701, false, &ref), 0);
		KUNIT_EXPECT_EQ(test, ref, sec_of(note));
		KUNIT_EXPECT_EQ(test, sd_pick(s, 0x701, true, &ref), 0);
		KUNIT_EXPECT_EQ(test, ref, sec_of(own));
		/* no folder in 0x702: one below another folder, also on 1.1,
		 * which has no list of them but the object table
		 */
		KUNIT_EXPECT_EQ(test, sd_pick(s, 0x702, true, &ref), 0);
		KUNIT_EXPECT_EQ(test, ref, sec_of(own));
		untouched(test, s);
		/* the default descriptor, without a row for the file's */
		ref = sec_of(note);
		sec_put(test, s, own, 1ULL << 32 | refs_wsd_default_1x(vkey, true));
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, sd_pick(s, 0x701, false, &ref), 0);
		KUNIT_EXPECT_EQ(test, ref, sec_of(note));
		/* a sibling whose reference has no row is none */
		sec_put(test, s, note, 1ULL << 32 | 0x12345678);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, sd_pick(s, 0x701, false, &ref), -EOPNOTSUPP);
done:
		ws_finish(s);
		refs_volume_close(vol);
		ws_free(s);
		free(s);
	}
	free(key);
	free(note);
	free(own);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- create (T052) ---- */

/* The key of an ASCII name's row, in UTF-16 when @u is not 0: name and unit */
static void new_name(struct file *f, u64 dir, const char *name, u16 u)
{
	name_row(f, dir, name, 1);
	if (u) {
		refs_put_le16(f->key + f->klen, u);
		f->klen += 2;
	}
}

static int create_at(struct ws *s, const struct file *f, u64 now,
		     struct refs_wns_new *nw)
{
	struct refs_wns_ctx c;

	memset(nw, 0, sizeof(*nw));
	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_create(s->w.tx, &c, f->dir, NAME(f),
						      UNITS(f), now, nw), 0);
}

static int mkdir_at(struct ws *s, const struct file *f, u64 now, u64 *id)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_mkdir(s->w.tx, &c, &s->w.ids, f->dir,
						     NAME(f), UNITS(f), now, id), 0);
}

/* The name of @f goes, a file's or a folder's */
static int delete_at(struct ws *s, const struct file *f, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, f->key[2] == 2 ?
			       refs_wns_rmdir(s->w.tx, &c, f->dir, NAME(f),
					      UNITS(f), now) :
			       refs_wns_unlink(s->w.tx, &c, f->dir, NAME(f),
					       UNITS(f), now), 0);
}

static u32 entries(const char *a)
{
	u32 n = 0;

	for (; *a; a += entry_len(a))
		n++;
	return n;
}

/* Entries of @a that are not the same in @b */
static u32 entries_gone(const char *a, const char *b)
{
	u32 n = 0;

	while (*a) {
		size_t l = entry_len(a);
		/* without the comma or bracket before an entry */
		size_t skip = strcspn(a, "{") < l ? strcspn(a, "{") : 0;
		char *one = strndup(a + skip, l - skip);

		n += !strstr(b, one);
		free(one);
		a += l;
	}
	return n;
}

/* The object table's value of folder @dir */
static u32 obj_now(struct kunit *test, struct ws *s, u64 dir, u8 *val)
{
	u32 len = 0;

	KUNIT_ASSERT_EQ(test, refs_wobj_get(s->w.tx, dir, val, 64, &len, NULL), 0);
	return len;
}

#define MAX_DIRS	4

struct folder {
	u64 id;
	bool root;
	struct file own;	/* its own record */
	struct file ref;	/* its row in its parent */
	u8 obj[64];
	u32 olen;
	u64 next;		/* file number */
	u64 last;		/* time of the last create */
};

static void folder_get(struct kunit *test, struct ws *s, struct refs_volume *vol,
		       struct folder *d)
{
	struct file *key = calloc(1, sizeof(*key));

	KUNIT_ASSERT_NOT_NULL(test, key);
	own_key(key, d->id);
	row_now(test, vol, d->id, key, &d->own);
	d->next = refs_le64(d->own.rec + SI + 0x68);
	d->olen = obj_now(test, s, d->id, d->obj);
	free(key);
}

/* A new file of @f, number @no, made at @now: its rows as the facts have them */
static void created(struct kunit *test, struct refs_volume *vol,
		    const struct folder *d, const struct file *f, u64 no, u64 now)
{
	struct file *is = calloc(1, sizeof(*is)), *key = calloc(1, sizeof(*key));
	const u8 *si;
	u32 nb = f->klen - 4;
	u8 zero[8] = {};
	u32 i;

	KUNIT_ASSERT_TRUE(test, is && key);
	row_now(test, vol, d->id, f, is);
	si = is->rec + SI;
	KUNIT_EXPECT_EQ(test, is->flags, 8);
	KUNIT_EXPECT_EQ(test, is->len, REFS_W1X_REC_LEN);
	for (i = 0; i < 4; i++)
		KUNIT_EXPECT_EQ(test, refs_le64(si + 8 * i), now);
	KUNIT_EXPECT_EQ(test, refs_le32(si + 0x20), 0x20U);
	KUNIT_EXPECT_EQ(test, refs_le64(si + 0x28), d->id);
	KUNIT_EXPECT_EQ(test, refs_le64(si + 0x30), no);
	KUNIT_EXPECT_EQ(test, refs_le32(si + 0x3C), 1U);
	/* the 0x20 row: folder, then number; the name (F-V1X-053) */
	key->dir = d->id;
	key->klen = 24;
	key->key[0] = 0x20;
	key->key[3] = 0x80;
	refs_put_le64(key->key + 8, d->id);
	refs_put_le64(key->key + 16, no);
	row_now(test, vol, d->id, key, is);
	KUNIT_EXPECT_EQ(test, is->flags, 0);
	KUNIT_EXPECT_EQ(test, is->len, (12 + nb + 7) / 8 * 8);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec), 0ULL);
	KUNIT_EXPECT_EQ(test, refs_le16(is->rec + 8), 12);
	KUNIT_EXPECT_EQ(test, refs_le16(is->rec + 10), nb);
	KUNIT_EXPECT_TRUE(test, !memcmp(is->rec + 12, NAME(f), nb));
	KUNIT_EXPECT_TRUE(test, !memcmp(is->rec + 12 + nb, zero, is->len - 12 - nb));
	free(key);
	free(is);
}

/* Folder @d after its creates: three times and the counter, no other byte */
static void folder_same(struct kunit *test, struct refs_volume *vol,
			struct folder *d)
{
	struct file *is = calloc(1, sizeof(*is));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, is);
	row_now(test, vol, d->id, &d->own, is);
	for (i = 1; i < 4; i++)
		refs_put_le64(d->own.rec + SI + 8 * i, d->last);
	refs_put_le64(d->own.rec + SI + 0x68, d->next);
	KUNIT_EXPECT_EQ(test, is->len, d->own.len);
	KUNIT_EXPECT_EQ(test, is->flags, d->own.flags);
	KUNIT_EXPECT_TRUE(test, !memcmp(is->rec, d->own.rec, is->len));
	if (!d->root) {
		row_now(test, vol, d->ref.dir, &d->ref, is);
		for (i = 1; i < 4; i++)
			refs_put_le64(d->ref.rec + REF_TIMES + 8 * i, d->last);
		KUNIT_EXPECT_EQ(test, is->len, d->ref.len);
		KUNIT_EXPECT_EQ(test, is->flags, d->ref.flags);
		KUNIT_EXPECT_TRUE(test, !memcmp(is->rec, d->ref.rec, is->len));
	}
	free(is);
}

/* The object table's row: the reference changes, and on 1.2 the counter */
static void folder_obj(struct kunit *test, struct ws *s, struct folder *d,
		       u8 vkey)
{
	u8 is[64];
	u32 len = obj_now(test, s, d->id, is);

	KUNIT_EXPECT_EQ(test, len, vkey == REFS_WVER_11 ? 24U : 48U);
	KUNIT_ASSERT_EQ(test, len, d->olen);
	if (vkey == REFS_WVER_12)
		refs_put_le64(d->obj + 0x28, d->next);
	KUNIT_EXPECT_TRUE(test, !memcmp(is + 24, d->obj + 24, len - 24));
}

/* The root and folders below it */
static u32 folders(struct kunit *test, struct ws *s, struct refs_volume *vol,
		   struct refs_dev *dev, struct folder *d)
{
	struct file *f = calloc(NFILES, sizeof(*f));
	u32 i, n, k = 0;

	KUNIT_ASSERT_NOT_NULL(test, f);
	n = pick(test, dev, f, NFILES, true);
	d[k].id = 0x600;
	d[k].root = true;
	for (i = 0; i <= n; i++) {
		folder_get(test, s, vol, &d[k]);
		if (!(refs_le32(d[k].own.rec + SI + SI_ATTR) & ATTR_INTEG))
			k++;
		if (k == MAX_DIRS || i == n)
			break;
		d[k].id = refs_le64(f[i].rec);
		d[k].root = false;
		d[k].ref = f[i];
	}
	free(f);
	return k;
}

#define NEW_FILES	40	/* over a leaf's 14 records in every folder */

/*
 * New files in several folders, more than their leaves hold, in two commits:
 * their rows, the folders' records and rows, and nothing else on the volume
 */
static void w1x_create(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct folder *d = calloc(MAX_DIRS, sizeof(*d));
		struct file *f = calloc(1, sizeof(*f));
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_volume *vol;
		struct refs_wns_new nw;
		struct look before, after;
		char name[40];
		u64 first[MAX_DIRS], bytes;
		u8 vkey;
		u32 n;

		KUNIT_ASSERT_TRUE(test, d && f && s);
		look_at(test, v[i].dev, &before);
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		vkey = refs_wver_key(&vol->vbr);
		start(test, s, v[i].dev);
		n = folders(test, s, vol, v[i].dev, d);
		KUNIT_ASSERT_TRUE(test, n >= (v[i].built ? 2 : 0));
		for (j = 0; j < n; j++)
			first[j] = d[j].next;
		for (k = 0; k < NEW_FILES; k++) {
			for (j = 0; j < n; j++) {
				d[j].last = NOW + 100 * k + j;
				snprintf(name, sizeof(name), "made %02u%.*s%u",
					 k * 17 % NEW_FILES, k % 23,
					 "with a rather long name", j);
				new_name(f, d[j].id, name, 0);
				KUNIT_ASSERT_EQ(test, create_at(s, f, d[j].last, &nw), 0);
				KUNIT_EXPECT_EQ(test, nw.number, d[j].next);
				d[j].next++;
				/* another case is the same name, in this transaction too */
				f->key[4] ^= 0x20;
				KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw), -EEXIST);
			}
			if (k == 10)
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (j = 0; j < n; j++)
			folder_obj(test, s, &d[j], vkey);
		/* the same names again after a commit */
		if (n)
			KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw), -EEXIST);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		bytes = refs_wdev_nevents(s->rec);
		refs_volume_close(vol);

		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		for (j = 0; j < n; j++) {
			for (k = 0; k < NEW_FILES; k++) {
				snprintf(name, sizeof(name), "made %02u%.*s%u",
					 k * 17 % NEW_FILES, k % 23,
					 "with a rather long name", j);
				new_name(f, d[j].id, name, 0);
				created(test, vol, &d[j], f, first[j] + k,
					NOW + 100 * k + j);
			}
			folder_same(test, vol, &d[j]);
		}
		refs_volume_close(vol);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, after.c.read_errors, before.c.read_errors);
		KUNIT_EXPECT_EQ(test, entries(after.text),
				entries(before.text) + n * NEW_FILES);
		/* the folders have new times */
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= n);
		printf("        # %s: %u folders, %u files, %llu events\n", v[i].name, n,
		       n * NEW_FILES, (unsigned long long)bytes);
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
		free(f);
		free(d);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * What format gives the root directory, 1.1 and 1.2 alike: the only
 * descriptor with entries of a new 1.1 volume (hash 0xC1C574AC)
 */
static const u8 root_sd[212] = {
	0x01, 0x00, 0x04, 0x80, 0xB8, 0x00, 0x00, 0x00, 0xC8, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0xA4, 0x00,
	0x07, 0x00, 0x00, 0x00, 0x00, 0x03, 0x18, 0x00, 0xFF, 0x01, 0x1F, 0x00,
	0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
	0x20, 0x02, 0x00, 0x00, 0x00, 0x03, 0x14, 0x00, 0xFF, 0x01, 0x1F, 0x00,
	0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
	0x00, 0x0B, 0x14, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x18, 0x00,
	0xA9, 0x00, 0x12, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x20, 0x00, 0x00, 0x00, 0x21, 0x02, 0x00, 0x00, 0x00, 0x02, 0x18, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x20, 0x00, 0x00, 0x00, 0x21, 0x02, 0x00, 0x00, 0x00, 0x03, 0x18, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x20, 0x00, 0x00, 0x00, 0x21, 0x02, 0x00, 0x00, 0x00, 0x03, 0x14, 0x00,
	0xA9, 0x00, 0x12, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
	0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
};

/* The one descriptor of @now that @was has not; -1: none, -2: several */
static int sds_new(const struct sds *was, const struct sds *now)
{
	int hit = -1;
	u32 i;

	for (i = 0; i < now->n; i++)
		if (sds_find(was, now->hash[i]) < 0)
			hit = hit == -1 ? (int)i : -2;
	return hit;
}

/*
 * A folder whose descriptor nothing has inherited yet, as on a new volume:
 * the inherited one is computed and gets a row in object 0x530, in order,
 * with the plain hash (F-V1X-054 (c)); the next file takes that row
 */
static void w1x_sd_add(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f)), *own = calloc(1, sizeof(*own));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, len, added = 0;
	u8 want[512];

	KUNIT_ASSERT_TRUE(test, f && own);
	KUNIT_ASSERT_EQ(test, refs_wsd_hash(root_sd, sizeof(root_sd)), 0xC1C574ACU);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		u64 dir = v[i].built ? 0x701 : 0x600;
		struct look before, after;
		struct refs_volume *vol;
		struct sds was, now;
		const u8 *group;
		u64 ref;
		int at, from;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		if (v[i].built) {
			u8 key[16], val[256];
			u32 vl = refs_wsd_row(root_sd, sizeof(root_sd), 0xC1C574ACU,
					      1, key, val, sizeof(val));

			/* no sibling to copy from, the root's descriptor */
			KUNIT_ASSERT_EQ(test, row_edit(s, 0x530, key, 16, val, vl), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
			own_key(f, dir);
			row_now(test, vol, dir, f, own);
			refs_volume_close(vol);
			sec_put(test, s, own, 1ULL << 32 | 0xC1C574ACU);
			name_row(f, dir, "note.txt", 1);
			KUNIT_ASSERT_EQ(test, row_edit(s, dir, f->key, f->klen, NULL, 0),
					0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		sds_get(test, vol, &was);
		refs_volume_close(vol);
		new_name(f, dir, "first", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
		/* in the same transaction, and after its commit */
		new_name(f, dir, "second", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		new_name(f, dir, "third", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);

		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		sds_get(test, vol, &now);
		row_now(test, vol, dir, f, own);
		ref = sec_of(own);
		new_name(f, dir, "first", 0);
		row_now(test, vol, dir, f, own);
		KUNIT_EXPECT_EQ(test, sec_of(own), ref);
		KUNIT_EXPECT_EQ(test, ref >> 32, 1ULL);
		at = sds_find(&now, (u32)ref);
		KUNIT_ASSERT_TRUE(test, at >= 0);
		/* what the folder's descriptor passes on, whoever's group it is */
		own_key(f, dir);
		row_now(test, vol, dir, f, own);
		from = sds_find(&now, (u32)sec_of(own));
		KUNIT_ASSERT_TRUE(test, from >= 0);
		if (sds_new(&was, &now) == -1) {
			/* a row of the volume, with the group of its accounts */
			KUNIT_EXPECT_FALSE(test, v[i].built);
			KUNIT_EXPECT_EQ(test, now.n, was.n);
		} else {
			KUNIT_EXPECT_EQ(test, now.n, was.n + 1);
			KUNIT_EXPECT_EQ(test, sds_new(&was, &now), at);
			KUNIT_ASSERT_EQ(test, refs_wsd_group(now.sd[from], now.len[from],
							     &group), 0);
			KUNIT_ASSERT_EQ(test, refs_wsd_inherit(now.sd[from], now.len[from],
							       false, refs_wsd_sid_admins,
							       group, want, sizeof(want),
							       &len), 0);
			KUNIT_EXPECT_EQ(test, len, now.len[at]);
			KUNIT_EXPECT_TRUE(test, !memcmp(want, now.sd[at], len));
			added++;
		}
		refs_volume_close(vol);
		look_at(test, s->ov, &after);
		if (!v[i].built) {
			KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
			KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
			KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
			KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text) + 3);
			KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= 1);
		}
		printf("        # %s: descriptor %08x, %u rows, %u before\n", v[i].name,
		       (u32)ref, now.n, was.n);
		sds_put(&now);
		sds_put(&was);
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
	}
	KUNIT_EXPECT_TRUE(test, added >= 2);
	free(own);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* What a create refuses, with nothing changed (FR-031, FR-034) */
static void w1x_create_refused(struct kunit *test)
{
	static const struct { const char *name; u16 unit; int ret; } bad[] = {
		{ "dot.", 0, -EINVAL }, { "space ", 0, -EINVAL },
		{ "con", 0, -EINVAL }, { "a:b", 0, -EINVAL },
		{ "NOTE.TXT", 0, -EEXIST }, { "note.txt", 0, -EEXIST },
	};
	struct vol v[MAX_VOLS];
	struct file *f = calloc(1, sizeof(*f));
	struct refs_wns_new nw;
	u32 nv, i, k;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		for (k = 0; k < ARRAY_SIZE(bad); k++) {
			new_name(f, 0x701, bad[k].name, bad[k].unit);
			KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw), bad[k].ret);
			untouched(test, s);
		}
		/* a neighbour of those units is a name as any other */
		new_name(f, 0x701, "x", 0x00FE);
		KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw), 0);
		/* no such folder */
		new_name(f, 0x7F0, "x", 0);
		KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw), -ENOENT);
		KUNIT_EXPECT_EQ(test, refs_wtx_state(s->w.tx), REFS_WTX_OPEN);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* What the second index root of folder @dir says (F-V1X-051) */
static void second_root(struct kunit *test, struct refs_dev *dev, u64 dir,
			struct refs_w1x_own *own)
{
	struct refs_volume *vol;
	struct refs_object o;
	struct refs_wnode n;
	struct refs_page *pg;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc, NULL, &o.root, dir,
					     REFS_PAGE_ROOT, &pg), 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_load(&n, &vol->vbr, pg, 0, NULL, NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_copy(own, n.own), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_open(own, &vol->pc, dir, false), 0);
	refs_wnode_release(&n);
	refs_page_put(pg);
	refs_volume_close(vol);
}

/* The same, in words: rows by leaf */
static u32 leaves_say(const struct refs_w1x_own *o, char *say, size_t len)
{
	u32 i, k = 0, n, most = 0;

	snprintf(say, len, "%u clusters, in the root", o->n);
	for (i = 0; i < o->nleaf; i++) {
		for (n = 0; k < o->n && o->rows[k].start <= o->leaf[i].hi; k++)
			n++;
		most = n > most ? n : most;
		if (!i)
			snprintf(say, len, "%u clusters, leaves of", o->n);
		snprintf(say + strlen(say), len - strlen(say), " %u", n);
	}
	return most;
}

#define MANY	5000

/*
 * Many files in one folder (T116, T125): its clusters leave the root page for
 * one leaf, then for several, and the files go again, in an order of their
 * own, until the folder can go. The blocks a commit gives back are asked for
 * first (-EAGAIN)
 */
static void w1x_create_many(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, k, again;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < 2; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_w1x_own own;
		char name[16], say[400];
		u32 most = 0, leaves = 0;
		struct look l;
		u64 dir, free0;
		int ret = 0;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		free0 = refs_w1x_free_pages(s->w.al1);
		new_name(f, 0x600, "crowd", 0);
		KUNIT_ASSERT_EQ(test, mkdir_at(s, f, NOW, &dir), 0);
		for (k = 0, again = 0; k < MANY; k++) {
			snprintf(name, sizeof(name), "g%05u", k * 7919 % MANY);
			new_name(f, dir, name, 0);
			ret = create_at(s, f, NOW + k, &nw);
			if (ret == -EAGAIN) {
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				ret = create_at(s, f, NOW + k, &nw);
				again++;
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			if (k % 1000 != 999)
				continue;
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			look_at(test, s->ov, &l);
			KUNIT_EXPECT_STREQ(test, l.c.first, "");
			KUNIT_EXPECT_EQ(test, l.c.errors, 0);
			free(l.text);
			second_root(test, s->ov, dir, &own);
			most = leaves_say(&own, say, sizeof(say));
			leaves = own.nleaf;
			KUNIT_EXPECT_TRUE(test, most <= 194);
			refs_w1x_own_release(&own);
			printf("        # %s: %u files, %u commits first, %s\n",
			       v[i].name, k + 1, again, say);
		}
		KUNIT_EXPECT_TRUE(test, leaves > 1);
		for (k = 0; k < MANY; k++) {
			snprintf(name, sizeof(name), "g%05u", k * 3571 % MANY);
			name_row(f, dir, name, 1);
			ret = delete_at(s, f, NOW + k);
			if (ret == -EAGAIN) {
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				ret = delete_at(s, f, NOW + k);
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			if (k % 1000 != 999 && k != MANY - 5)
				continue;
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			look_at(test, s->ov, &l);
			KUNIT_EXPECT_STREQ(test, l.c.first, "");
			KUNIT_EXPECT_EQ(test, l.c.errors, 0);
			free(l.text);
			second_root(test, s->ov, dir, &own);
			leaves_say(&own, say, sizeof(say));
			leaves = own.nleaf;
			refs_w1x_own_release(&own);
			printf("        # %s: %u files left, %s\n", v[i].name,
			       MANY - k - 1, say);
		}
		/* it does not go back into the root page */
		KUNIT_EXPECT_EQ(test, leaves, 1);
		name_row(f, 0x600, "crowd", 2);
		KUNIT_ASSERT_EQ(test, delete_at(s, f, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &l);
		KUNIT_EXPECT_STREQ(test, l.c.first, "");
		KUNIT_EXPECT_EQ(test, l.c.errors, 0);
		KUNIT_EXPECT_TRUE(test, refs_w1x_free_pages(s->w.al1) + 4 >= free0);
		free(l.text);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- names with the 226 code units (T103) ---- */

struct tables {
	u64 id[32];
	u32 n;
};

static int tables_cb(void *ctx, const struct refs_object *o)
{
	struct tables *t = ctx;

	if (o->id >= 0x600 && t->n < ARRAY_SIZE(t->id))
		t->id[t->n++] = o->id;
	return 0;
}

/* The file names of folder @dir, in the order of its rows */
static void names_of(struct kunit *test, struct refs_volume *vol, u64 dir,
		     struct names *l)
{
	struct refs_object o;
	struct refs_tree t;

	l->n = 0;
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	t = (struct refs_tree){ .pc = &vol->pc, .cmap = &vol->cmap,
				.root = &o.root, .table_id = dir };
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, names_row, l, NULL), 0);
}

/*
 * 1.1 takes the names and stores them in the order Windows has them in, and
 * the other member of a pair is the same name; 1.2 refuses new ones with a
 * lower member (FR-034) and changes the ones that are there. The folders of
 * names are those of EXP-918 and EXP-919, made again in the root of a 1.1
 * volume of Windows.
 */
static void w1x_names_pairs(struct kunit *test)
{
	/* a pair of each kind: 1.x upcase, 3.x upcase (F-V1X-042) */
	static const u16 pair[][2] = {
		{ 0x0178, 0x00FF }, { 0x1F08, 0x1F00 }, { 0x1F49, 0x1F41 },
		{ 0x01F7, 0x01BF }, { 0x2C62, 0x026B }, { 0xA77D, 0x1D79 } };
	struct file *f = calloc(1, sizeof(*f)), *is = calloc(1, sizeof(*is));
	struct names l, got;
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	struct refs_volume *vol;
	u32 nv, i, j, k, to = 0, made = 0, equal = 0;

	KUNIT_ASSERT_TRUE(test, f && is);
	names_init(test, &l);
	names_init(test, &got);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		bool v11;

		KUNIT_ASSERT_NOT_NULL(test, s);
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		v11 = refs_wver_key(&vol->vbr) == REFS_WVER_11;
		refs_volume_close(vol);
		start(test, s, v[i].dev);
		for (k = 0; k < ARRAY_SIZE(pair); k++) {
			new_name(f, 0x600, "pair ", pair[k][k & 1]);
			KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw),
					v11 || !(k & 1) ? 0 : -EINVAL);
			if (!v11 && !k) {
				/* the lower member anywhere in the name */
				new_name(f, 0x600, "PAIR", pair[1][1]);
				KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw),
						-EINVAL);
			}
			new_name(f, 0x600, "pair ", pair[k][!(k & 1)]);
			KUNIT_EXPECT_EQ(test, create_at(s, f, NOW, &nw),
					!v11 && !(k & 1) ? -EINVAL :
					v[i].built || !v11 ? 0 : -EEXIST);
			/* this writer finds it by the other member too; the
			 * builder's table maps ASCII only
			 */
			if (v11 || (k & 1) || !v[i].built)
				KUNIT_EXPECT_EQ(test, set_attr(s, f, 0x2, NOW), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		ws_free(s);
		free(s);
	}
	for (i = 2; i < nv && to < 2; i++) {
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		if (refs_wver_key(&vol->vbr) == REFS_WVER_11)
			to = i;
		refs_volume_close(vol);
	}
	for (i = 2; i < nv && to; i++) {
		struct tables t = {};
		struct refs_volume *src;

		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &src), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_iter(src, tables_cb, &t), 0);
		for (j = 0; j < t.n; j++) {
			struct ws *s;
			struct look a;
			u32 same = 0, was = 0, n;
			int ret;

			names_of(test, src, t.id[j], &l);
			for (k = 0; k < l.n; k++)
				was += refs_wname_lower_pair(l.key[k] + 4,
							    (l.klen[k] - 4) / 2);
			if (!was || l.n > 600)
				continue;
			s = calloc(1, sizeof(*s));
			KUNIT_ASSERT_NOT_NULL(test, s);
			start(test, s, v[to].dev);
			for (k = 0; k < l.n; k++) {
				/* a step of a prime over the count mixes them */
				n = (u32)((u64)k * 7919 % l.n);
				f->dir = 0x600;
				memcpy(f->key, l.key[n], l.klen[n]);
				refs_put_le16(f->key + 2, 1);
				f->klen = l.klen[n];
				ret = create_at(s, f, NOW + k, &nw);
				if (ret == -EAGAIN) {
					KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
					ret = create_at(s, f, NOW + k, &nw);
				}
				/* 2012 R2 made two equal ones (F-V1X-057 (d)) */
				same += ret == -EEXIST;
				KUNIT_ASSERT_TRUE(test, !ret || ret == -EEXIST);
			}
			KUNIT_EXPECT_TRUE(test, same <= 1);
			KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
			look_at(test, s->ov, &a);
			KUNIT_EXPECT_STREQ(test, a.c.first, "");
			KUNIT_EXPECT_EQ(test, a.c.errors, 0);
			free(a.text);
			KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
			names_of(test, vol, 0x600, &got);
			/* Windows' list without the ones that are not there */
			for (k = 0, n = 0; k < got.n; k++) {
				u32 m;

				for (m = n; m < l.n; m++)
					if (l.klen[m] == got.klen[k] &&
					    !memcmp(l.key[m] + 4, got.key[k] + 4,
						    l.klen[m] - 4))
						break;
				if (m < l.n)
					n = m + 1, made++;
			}
			/* each of them was met going forward: the same order */
			KUNIT_EXPECT_EQ(test, made - equal, l.n - same);
			equal = made;
			printf("        # %s: folder %#llx, %u names, %u with the units\n",
			       v[i].name, (unsigned long long)t.id[j], l.n, was);
			refs_volume_close(vol);
			ws_free(s);
			free(s);
		}
		/* 1.2: a file with such a name gets another attribute */
		if (refs_wver_key(&src->vbr) == REFS_WVER_12 && t.n) {
			struct ws *s = calloc(1, sizeof(*s));
			struct file *p = calloc(MAX_READ / BS, sizeof(*p));
			struct walk w = { .vol = src, .f = p, .max = MAX_READ / BS,
					  .empty = true };

			KUNIT_ASSERT_TRUE(test, s && p);
			KUNIT_ASSERT_EQ(test, refs_obj_iter(src, dir_cb, &w), 0);
			for (k = 0; k < w.n; k++)
				if (refs_wname_lower_pair(NAME(&p[k]), UNITS(&p[k])))
					break;
			if (k < w.n) {
				start(test, s, v[i].dev);
				KUNIT_EXPECT_EQ(test, set_attr(s, &p[k], 0x2, NOW), 0);
				KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
				KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL,
								       &vol), 0);
				row_now(test, vol, p[k].dir, &p[k], is);
				KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x10), NOW);
				refs_volume_close(vol);
				ws_free(s);
				printf("        # %s: an old name changed\n", v[i].name);
			}
			free(p);
			free(s);
		}
		refs_volume_close(src);
	}
	names_put(&got);
	names_put(&l);
	free(is);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- crash cuts of the operations that make and size files ---- */

#define MAX_SNAPS	24

/* The listings after the commits of a run */
struct snaps {
	char *text[MAX_SNAPS];
	u32 n;
};

/* Commit, and keep what the volume lists then */
static void snap(struct kunit *test, struct ws *s, struct snaps *l)
{
	struct look k;

	KUNIT_ASSERT_TRUE(test, l->n < MAX_SNAPS);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	look_at(test, s->ov, &k);
	KUNIT_EXPECT_STREQ(test, k.c.first, "");
	KUNIT_EXPECT_EQ(test, k.c.errors, 0);
	KUNIT_EXPECT_EQ(test, k.c.warnings, 0);
	l->text[l->n++] = k.text;
}

/*
 * Every prefix of the writes, whole, without a write the device had not
 * flushed, and with the last one torn: no finding, and the names, sizes,
 * times and data (its SHA-256) of one of the commits
 */
static u32 cuts_ok(struct kunit *test, struct ws *s, struct refs_dev *base,
		   const struct snaps *l)
{
	static const struct { int loss; u32 sector; } how[] = {
		{ WS_LOSS_NONE, 0 }, { WS_LOSS_DROP, 0 },
		{ WS_LOSS_TEAR, 512 }, { WS_LOSS_TEAR, 4096 } };
	u32 k, h, j, states = 0;
	struct refs_dev *cut;
	struct look is;

	for (k = 0; k <= refs_wdev_nevents(s->rec); k++) {
		for (h = 0; h < ARRAY_SIZE(how); h++) {
			KUNIT_ASSERT_EQ(test, ws_cut(s->rec, base, k, k + 1,
						     how[h].loss, how[h].sector,
						     &cut), 0);
			look_at(test, cut, &is);
			KUNIT_EXPECT_STREQ(test, is.c.first, "");
			KUNIT_EXPECT_EQ(test, is.c.errors, 0);
			KUNIT_EXPECT_EQ(test, is.c.read_errors, 0);
			for (j = 0; j < l->n && strcmp(l->text[j], is.text); j++)
				;
			KUNIT_EXPECT_TRUE(test, j < l->n);
			free(is.text);
			refs_dev_put(cut);
			states++;
		}
	}
	return states;
}

static void snaps_put(struct snaps *l)
{
	while (l->n)
		free(l->text[--l->n]);
}

/* Creates that split leaves, in three commits, cut at every write */
static void w1x_create_cuts(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, k, states = 0;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct snaps l = {};
		struct look first;
		char name[16];

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &first);
		/* also new volumes of Windows, where a descriptor comes too */
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			free(s);
			continue;
		}
		l.text[l.n++] = first.text;
		start(test, s, v[i].dev);
		for (k = 0; k < 45; k++) {
			snprintf(name, sizeof(name), "c%02u", k * 7 % 45);
			new_name(f, k % 3 && v[i].built ? 0x701 : 0x600, name, 0);
			KUNIT_ASSERT_EQ(test, create_at(s, f, NOW + k, &nw), 0);
			if (k % 15 == 14)
				snap(test, s, &l);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		states += cuts_ok(test, s, v[i].dev, &l);
		snaps_put(&l);
		ws_free(s);
		free(s);
	}
	printf("        # %u states\n", states);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static u64 dir_of(struct kunit *test, struct ws *s, const char *path);
static u32 wide_vols(struct kunit *test, struct vol *v);
static u32 wide_vols_j(struct kunit *test, struct vol *v);
static int core_move(struct kunit *test, struct ws *s, const char *path,
		     const char *dst, u64 now);

#define CROWD	8000
#define CROWD_STEP	8

/*
 * Step @k of the life of folder "crowd": CROWD files come, then go, a commit
 * after each CROWD_STEP; with @l every state of the volume is kept
 */
static void crowd_step(struct kunit *test, struct ws *s, u32 k, struct snaps *l)
{
	struct file *f = calloc(1, sizeof(*f));
	struct refs_wns_new nw;
	u32 i, t;
	u64 dir;

	KUNIT_ASSERT_NOT_NULL(test, f);
	if (!k) {
		new_name(f, 0x600, "crowd", 0);
		KUNIT_ASSERT_EQ(test, mkdir_at(s, f, NOW, &dir), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	}
	dir = dir_of(test, s, "/crowd");
	for (i = k * CROWD_STEP; i < (k + 1) * CROWD_STEP; i++) {
		bool new = i < CROWD;
		char name[16];
		int ret = -EAGAIN;

		snprintf(name, sizeof(name), "g%05u", i % CROWD * (new ? 7919 : 3571) %
			 CROWD);
		new_name(f, dir, name, 0);
		for (t = 0; t < 2 && ret == -EAGAIN; t++) {
			if (t && l)
				snap(test, s, l);
			else if (t)
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			ret = new ? create_at(s, f, NOW + i, &nw) :
				    delete_at(s, f, NOW + i);
		}
		KUNIT_ASSERT_EQ(test, ret, 0);
	}
	if (l)
		snap(test, s, l);
	else
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	free(f);
}

/*
 * The clusters of a folder move out of its root page, get a second leaf, and
 * a leaf goes: the commits that do it, cut at every write
 */
static void w1x_own_cuts(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k, j, states = 0;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < 2; i++) {
		u32 at[3] = {}, n = 0, leaves = 0;
		struct refs_w1x_own own;
		struct ws *s = calloc(1, sizeof(*s));

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		for (k = 0; k < 2 * CROWD / CROWD_STEP && n < 3; k++) {
			crowd_step(test, s, k, NULL);
			second_root(test, s->ov, dir_of(test, s, "/crowd"), &own);
			if (n < 2 ? own.nleaf > leaves : own.nleaf < leaves)
				at[n++] = k;
			leaves = own.nleaf;
			refs_w1x_own_release(&own);
		}
		KUNIT_ASSERT_EQ(test, n, 3);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		ws_free(s);
		for (j = 0; j < 3; j++) {
			struct ws *c = calloc(1, sizeof(*c));
			struct snaps l = {};
			struct look first;

			KUNIT_ASSERT_NOT_NULL(test, c);
			start(test, s, v[i].dev);
			for (k = 0; k < at[j]; k++)
				crowd_step(test, s, k, NULL);
			KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
			look_at(test, s->ov, &first);
			l.text[l.n++] = first.text;
			start(test, c, s->ov);
			crowd_step(test, c, at[j], &l);
			KUNIT_ASSERT_EQ(test, ws_finish(c), 0);
			states += cuts_ok(test, c, s->ov, &l);
			snaps_put(&l);
			ws_free(c);
			free(c);
			ws_free(s);
		}
		printf("        # %s: steps %u, %u, %u\n", v[i].name, at[0], at[1],
		       at[2]);
		free(s);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- sizes: append, extend, the gap rule, truncate (T056) ---- */

#define OLD_BYTE	0xE7	/* what lay in the free clusters before */
#define OLD_CLUSTERS	400U	/* the lowest free ones: those taken first */
#define MODEL_MAX	(3U << 20)
#define MODEL_FILES	4
#define FILL_FILES	200
#define EACH_FILES	2000
#define EACH_DONE	150

static int size_at(struct ws *s, const struct file *f, u64 size, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_setsize(s->w.tx, &c, f->dir, NAME(f),
						       UNITS(f), size, now), 0);
}

/* @base with old content in its lowest free clusters, as a view */
static struct refs_dev *with_old(struct kunit *test, struct refs_dev *base)
{
	struct ws *s = calloc(1, sizeof(*s));
	u8 *b = malloc(CS);
	struct refs_dev *ov;
	u32 i, k, n = 0;

	KUNIT_ASSERT_TRUE(test, s && b);
	memset(b, OLD_BYTE, CS);
	KUNIT_ASSERT_EQ(test, ws_ov_create(base, &ov), 0);
	start(test, s, base);
	for (i = 0; i < s->w.al1->tab[REFS_W1X_0D].n && n < OLD_CLUSTERS; i++) {
		const struct refs_w1x_arow *r = &s->w.al1->tab[REFS_W1X_0D].rows[i];

		for (k = 0; k < 1024 && n < OLD_CLUSTERS; k++) {
			u64 at = (r->start / 4 + k) * CS;

			if (r->bm[k / 8] & (1U << (k % 8)) || at + CS > ov->size)
				continue;
			KUNIT_ASSERT_EQ(test, refs_dev_write(ov, at, b, CS), 0);
			n++;
		}
	}
	KUNIT_ASSERT_TRUE(test, n > 100);
	KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
	ws_free(s);
	free(s);
	free(b);
	return ov;
}

/* ---- files with checksums (T077, T078) ---- */

#define SUM_ROOT	0x20002U	/* index root +0x14 with checksums */
#define SUM_HDR		0x08020001U	/* row +0x18: checksums of type 2 */
#define SUM_ROWS	194		/* rows of 84 bytes in one leaf */
#define SUM_CL		(SUM_ROWS + 8)

struct ext {
	u64 vcn;
	u64 n;
	u64 at;		/* in blocks, as stored */
};

/* The extent rows of a file with checksums */
struct sums {
	struct refs_volume *vol;
	struct kunit *test;
	struct ext e[SUM_CL];
	u64 crc[SUM_CL];	/* of the four of each cluster's first row */
	u32 n;
	u32 level;
	u32 long_rows;		/* of more than one cluster */
	u64 most;		/* clusters in one row */
};

static int sums_cb(void *ctx, const struct refs_row *row)
{
	struct sums *x = ctx;
	struct kunit *test = x->test;
	u64 n = refs_le64(row->val + REFS_V1X_EXT_COUNT), i;
	u64 at = refs_le64(row->val + REFS_V1X_EXT_BLOCK);
	u8 *b = malloc(BS);

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_TRUE(test, x->n < SUM_CL);
	KUNIT_EXPECT_EQ(test, refs_le32(row->val + 0x18), SUM_HDR);
	KUNIT_EXPECT_EQ(test, (u64)refs_le32(row->val + REFS_V1X_EXT_CSUM_LEN), 8 * n);
	KUNIT_ASSERT_EQ(test, (u64)row->val_len, REFS_V1X_EXT_SIZE + 8 * n);
	/* as Windows takes them: of the block as it is stored */
	for (i = 0; i < n; i++) {
		KUNIT_ASSERT_EQ(test, refs_dev_read(x->vol->pc.dev, (at + i) * BS, b,
						    BS), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(row->val + REFS_V1X_EXT_SIZE + 8 * i),
				refs_crc64_nvme(b, BS));
	}
	free(b);
	x->crc[x->n] = refs_crc64_nvme(row->val + REFS_V1X_EXT_SIZE, 32);
	x->e[x->n++] = (struct ext){ refs_le64(row->val), n, at };
	x->long_rows += n > 4;
	x->most = n / 4 > x->most ? n / 4 : x->most;
	return 0;
}

/* The record of @f on @dev and its rows: every checksum is that of its block */
static void sums_now(struct kunit *test, struct refs_dev *dev, const struct file *f,
		     struct file *is, struct sums *x)
{
	struct refs_volume *vol;
	struct refs_tree_info ti = {};
	struct refs_dev *view;
	struct refs_tree t = {};
	struct data_row d;

	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	row_now(test, vol, f->dir, f, is);
	KUNIT_ASSERT_TRUE(test, data_row(vol, is, &d));
	KUNIT_ASSERT_EQ(test, refs_w1x_sum_get(d.val, d.len, &is->sum), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(d.val + 0x14), SUM_ROOT);
	KUNIT_EXPECT_TRUE(test, refs_le32(is->rec + SI + SI_ATTR) & ATTR_INTEG);
	memset(x, 0, sizeof(*x));
	x->vol = vol;
	x->test = test;
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.table_id = f->dir;
	t.emb = d.val;
	t.emb_len = d.len;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, sums_cb, x, &ti), 0);
	x->level = ti.root_level;
	refs_volume_close(vol);
	refs_dev_put(view);
}

/* Files with checksums, up to @max */
static u32 pick_sums(struct kunit *test, struct refs_dev *dev, struct file *f, u32 max)
{
	struct walk w = { .f = f, .max = max, .sums = true };
	struct refs_dev *view;

	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &w.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_iter(w.vol, dir_cb, &w), 0);
	refs_volume_close(w.vol);
	refs_dev_put(view);
	return w.n;
}

/* What Windows' files with checksums look like (F-V1X-020, F-V1X-052 (a)) */
static void w1x_sums_windows(struct kunit *test)
{
	struct file *f = calloc(EACH_FILES, sizeof(*f)), *is = calloc(1, sizeof(*is));
	struct sums *x = calloc(1, sizeof(*x));
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, f && is && x);
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		u32 n = pick_sums(test, v[i].dev, f, EACH_FILES), rows = 0, lng = 0;
		u32 leaf = 0, two = 0, sparse = 0;
		u64 most = 0;

		for (k = 0; k < n; k++) {
			sums_now(test, v[i].dev, &f[k], is, x);
			rows += x->n;
			lng += x->long_rows;
			leaf += x->level > 0;
			two += !x->level && x->n == 2;
			sparse += is->sum.sparse;
			most = x->most > most ? x->most : most;
			/* what is in the record fits its 184 bytes */
			KUNIT_EXPECT_TRUE(test, x->level || x->n * 52 <= 184);
		}
		KUNIT_EXPECT_TRUE(test, n || !v[i].built);
		printf("        # %s: %u files, %u rows, %u long (%llu), ",
		       v[i].name, n, rows, lng, (unsigned long long)most);
		printf("%u paged, %u with 2, %u sparse\n", leaf, two, sparse);
	}
	free(x);
	free(is);
	free(f);
	vols_put(v, nv);
}

/* ---- the content after any change ---- */

/* A file as it should be: every byte, and what it had of the volume */
struct model {
	struct file f;
	u8 *b;
	u64 size;
	u64 now;
	bool changed;
};

/* The file on the volume is the model: sizes, times, clusters, every byte */
static void model_is(struct kunit *test, struct refs_dev *dev, struct model *m)
{
	struct file *is = calloc(1, sizeof(*is));
	u8 *got = malloc(m->size + CS);
	struct refs_volume *vol;
	struct refs_dev *view;
	struct data_row d;
	u64 alloc = (m->size + CS - 1) / CS * CS;

	KUNIT_ASSERT_TRUE(test, is && got);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	row_now(test, vol, m->f.dir, &m->f, is);
	KUNIT_ASSERT_TRUE(test, data_row(vol, is, &d));
	KUNIT_ASSERT_EQ(test, refs_w1x_sum_get(d.val, d.len, &is->sum), 0);
	KUNIT_EXPECT_EQ(test, is->sum.size, m->size);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x40), m->size);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x48), is->sum.alloc);
	KUNIT_EXPECT_EQ(test, is->sum.bytes, 0ULL);
	if (m->changed) {
		KUNIT_EXPECT_EQ(test, is->sum.alloc, alloc);
		KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + SI_WRITE), m->now);
		KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x10), m->now);
		KUNIT_EXPECT_TRUE(test, refs_le32(is->rec + SI + SI_ATTR) & ATTR_ARCHIVE);
	}
	if (m->size) {
		content(test, vol, is, got, (u32)m->size);
		KUNIT_EXPECT_TRUE(test, !memcmp(got, m->b, m->size));
	}
	refs_volume_close(vol);
	refs_dev_put(view);
	free(got);
	free(is);
}

static u32 rnd(u32 *seed, u32 below)
{
	*seed = *seed * 1103515245U + 12345U;
	return (*seed >> 8) % below;
}

/*
 * Writes at any place, also far past the end, and sizes up and down, in any
 * order and in transactions of several, on clusters full of old content:
 * after every commit each file is byte for byte the model, zeros where
 * nothing was written, and no other file changed
 */
static void data_model(struct kunit *test, bool sums)
{
	struct file *is = calloc(1, sizeof(*is));
	struct sums *x1 = calloc(1, sizeof(*x1));
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k;
	u8 *w = malloc(300000);

	KUNIT_ASSERT_TRUE(test, w && is && x1);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct refs_dev *base = with_old(test, v[i].dev);
		struct model *m = calloc(MODEL_FILES, sizeof(*m));
		struct ws *s = calloc(1, sizeof(*s));
		struct file *f = calloc(NFILES, sizeof(*f));
		u32 seed = 7 + i, n, nf = sums ? 0 : 2, ops = 0, few = 0;
		struct refs_wns_new nw;
		struct refs_volume *vol;
		struct look before, after;
		u64 now = NOW;

		KUNIT_ASSERT_TRUE(test, m && s && f);
		look_at(test, base, &before);
		start(test, s, base);
		/* smaller than what Windows holds back */
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		n = sums ? pick_sums(test, base, f, NFILES) :
			   pick(test, base, f, NFILES, false);
		if (!n) {
			ws_finish(s);
			free(before.text);
			goto next;
		}
		KUNIT_ASSERT_EQ(test, refs_volume_open(base, NULL, &vol), 0);
		/* two new files, and two that are there */
		for (j = 0; j < nf; j++) {
			new_name(&m[j].f, 0x600, j ? "size b" : "size a", 0);
			KUNIT_ASSERT_EQ(test, create_at(s, &m[j].f, now, &nw), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (j = 0; j < n && nf < MODEL_FILES; j++)
			if (f[j].sum.size < MODEL_MAX / 2 && f[j].sum.size)
				m[nf++].f = f[j];
		for (j = 0; j < nf; j++) {
			m[j].b = calloc(1, MODEL_MAX);
			KUNIT_ASSERT_NOT_NULL(test, m[j].b);
			m[j].size = m[j].f.sum.size;
			if (m[j].size)
				content(test, vol, &m[j].f, m[j].b, (u32)m[j].size);
		}
		refs_volume_close(vol);

		for (k = 0; k < 160; k++) {
			struct model *x = &m[rnd(&seed, nf)];
			u32 kind = rnd(&seed, 8), len = 0;
			u64 off = 0, size;
			int ret;

			now++;
			if (kind < 5) {
				len = 1 + rnd(&seed, kind ? 90000 : 300000 - 1);
				off = rnd(&seed, 3) ? x->size :
				      rnd(&seed, (u32)x->size + 200000);
				for (j = 0; j < len; j++)
					w[j] = (u8)(j * 31 + k + 1) | 1;
				size = off + len > x->size ? off + len : x->size;
			} else {
				size = rnd(&seed, (u32)x->size + 200000);
				if (kind == 7)
					size = 0;
			}
			if (size > MODEL_MAX)
				continue;
			ret = kind < 5 ? write_at(s, &x->f, off, w, len, now) :
			      size_at(s, &x->f, size, now);
			if (ret == -EAGAIN) {
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				ret = kind < 5 ?
				      write_at(s, &x->f, off, w, len, now) :
				      size_at(s, &x->f, size, now);
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			ops++;
			if (kind < 5)
				memcpy(x->b + off, w, len);
			else if (size < x->size)
				memset(x->b + size, 0, x->size - size);
			x->size = size;
			x->now = now;
			x->changed = true;
			if (rnd(&seed, 4))
				continue;
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			few++;
			for (j = 0; j < nf; j++)
				model_is(test, s->ov, &m[j]);
			for (j = 0; sums && j < nf; j++)
				sums_now(test, s->ov, &m[j].f, is, x1);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		for (j = 0; j < nf; j++)
			model_is(test, s->ov, &m[j]);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, after.c.read_errors, before.c.read_errors);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text) + 2 * !sums);
		/* the files, and the root for the two creates */
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <=
				      nf - !sums);
		KUNIT_EXPECT_TRUE(test, ops > 80);
		printf("        # %s: %u files, %u changes, %u commits\n",
		       v[i].name, nf, ops, few);
		free(before.text);
		free(after.text);
		for (j = 0; j < nf; j++)
			free(m[j].b);
next:
		ws_free(s);
		free(f);
		free(s);
		free(m);
		refs_dev_put(base);
	}
	free(w);
	free(is);
	free(x1);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static void w1x_data_model(struct kunit *test)
{
	data_model(test, false);
}

/* The same for files with checksums, each of which is that of its block */
static void w1x_sums_model(struct kunit *test)
{
	data_model(test, true);
}

/* The extent rows of @f: in its record (@level 0) or in one leaf page */
static void table_is(struct kunit *test, struct refs_dev *dev,
		     const struct file *f, u32 level, u32 rows)
{
	struct file *is = calloc(1, sizeof(*is));
	struct refs_volume *vol;
	struct data_row d;

	KUNIT_ASSERT_NOT_NULL(test, is);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	row_now(test, vol, f->dir, f, is);
	KUNIT_ASSERT_TRUE(test, data_row(vol, is, &d));
	KUNIT_EXPECT_EQ(test, d.len, 352);
	KUNIT_EXPECT_EQ(test, d.val[0x88 + 0x0C], level);
	KUNIT_EXPECT_EQ(test, d.val[0x88 + 0x0D] & 3, level ? 3 : 2);
	KUNIT_EXPECT_EQ(test, refs_le64(d.val + 0x18), level);
	KUNIT_EXPECT_EQ(test, refs_le64(d.val + 0x20), level ? rows : 0);
	KUNIT_EXPECT_EQ(test, refs_le32(d.val + 0x88 + 0x14), level ? 1 : rows);
	refs_volume_close(vol);
	free(is);
}

#define EXTENTS		313	/* rows of 52 bytes in one leaf */

/*
 * Two files that grow by a cluster in turn, so that every cluster is an extent
 * (T069, T070): the fourth moves the rows into a page, the 314th is refused
 * before anything changes, and cut to three the rows are in the record again
 */
static void w1x_extents(struct kunit *test)
{
	static const u32 cut[] = { 200 * CS + 5, 5 * CS, 3 * CS + 1, 3 * CS, 9 * CS,
				   2 * CS, 1, 0 };
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k, n;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct model *m = calloc(2, sizeof(*m));
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_wns_new nw;
		struct look before, after;
		u64 now = NOW, free0;
		u32 again = 0;
		int ret = 0;

		KUNIT_ASSERT_TRUE(test, m && s);
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		free0 = refs_w1x_free_pages(s->w.al1);
		for (j = 0; j < 2; j++) {
			new_name(&m[j].f, 0x600, j ? "ext b" : "ext a", 0);
			KUNIT_ASSERT_EQ(test, create_at(s, &m[j].f, now, &nw), 0);
			m[j].changed = true;
			m[j].b = calloc(EXTENTS + 1, CS);
			KUNIT_ASSERT_NOT_NULL(test, m[j].b);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (k = 0; !ret && k <= EXTENTS; k++) {
			for (j = 0; j < 2 && !ret; j++) {
				u8 *at = m[j].b + k * CS;

				memset(at, 1 + (k * 2 + j) % 250, CS);
				ret = write_at(s, &m[j].f, k * CS, at, CS, ++now);
				if (ret == -EAGAIN) {
					KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
					again++;
					ret = write_at(s, &m[j].f, k * CS, at, CS,
						       now);
				}
				if (ret)
					break;
				m[j].size = (k + 1) * CS;
				m[j].now = now;
			}
			if (ret || (k > 6 && k % 60))
				continue;
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			for (j = 0; j < 2; j++) {
				model_is(test, s->ov, &m[j]);
				table_is(test, s->ov, &m[j].f, k > 2, k + 1);
			}
			look_at(test, s->ov, &after);
			KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
			KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
			free(after.text);
		}
		KUNIT_EXPECT_EQ(test, ret, -EFBIG);
		KUNIT_EXPECT_EQ(test, k, EXTENTS + 1);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		table_is(test, s->ov, &m[0].f, 1, EXTENTS);
		KUNIT_EXPECT_EQ(test, size_at(s, &m[0].f, (EXTENTS + 1) * CS, now),
				-EFBIG);
		untouched_since(test, s);
		/* a byte in the middle needs no page of the table */
		for (j = 0; j < 2; j++) {
			m[j].b[EXTENTS / 2 * CS] = 0xFE;
			m[j].now = ++now;
			KUNIT_EXPECT_EQ(test, write_at(s, &m[j].f, EXTENTS / 2 * CS,
						       m[j].b + EXTENTS / 2 * CS, 1,
						       now), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (n = 0; n < ARRAY_SIZE(cut); n++) {
			for (j = 0; j < 2; j++) {
				if (cut[n] < m[j].size)
					memset(m[j].b + cut[n], 0, m[j].size - cut[n]);
				m[j].size = cut[n];
				m[j].now = ++now;
				KUNIT_ASSERT_EQ(test, size_at(s, &m[j].f, cut[n], now),
						0);
			}
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			for (j = 0; j < 2; j++)
				model_is(test, s->ov, &m[j]);
			look_at(test, s->ov, &after);
			KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
			KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
			free(after.text);
			if (cut[n] <= 3 * CS)
				table_is(test, s->ov, &m[0].f, 0,
					 (cut[n] + CS - 1) / CS);
		}
		for (j = 0; j < 2; j++)
			KUNIT_ASSERT_EQ(test, delete_at(s, &m[j].f, ++now), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text));
		KUNIT_EXPECT_EQ(test, entries_gone(before.text, after.text), 0U);
		KUNIT_EXPECT_TRUE(test, refs_w1x_free_pages(s->w.al1) + 4 >= free0);
		printf("        # %s: %u commits asked for\n", v[i].name, again);
		free(after.text);
		free(before.text);
		for (j = 0; j < 2; j++)
			free(m[j].b);
		ws_free(s);
		free(s);
		free(m);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * The same kinds of change cut at every write. No step writes over data of
 * the commit before it, so every state is that of one commit: a byte of old
 * content, or a size without its data, would be a listing of none
 */
static void w1x_data_cuts(struct kunit *test)
{
	static const struct {
		u32 off;
		u32 len;	/* 0: the size becomes @off */
	} op[] = {
		{ 0, 100 }, { 100, 70000 }, { 200000, 5000 },	/* a gap */
		{ 500000, 0 },					/* extend */
		{ 300000, 10 }, { 150000, 0 },			/* truncate */
		{ 400000, 0 }, { 350000, 20000 }, { 0, 0 },
		{ 65536, 65536 }, { 65537, 0 },
	};
	struct file *f = calloc(2, sizeof(*f));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, j, k, states = 0;
	u8 *b = malloc(70000);

	KUNIT_ASSERT_TRUE(test, f && b);
	memset(b, 0x5C, 70000);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_dev *base;
		struct snaps l = {};
		struct look first;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &first);
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			free(s);
			continue;
		}
		l.text[l.n++] = first.text;
		base = with_old(test, v[i].dev);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		new_name(&f[0], 0x600, "cut a", 0);
		new_name(&f[1], 0x600, "cut b", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, &f[0], NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, create_at(s, &f[1], NOW, &nw), 0);
		for (k = 0; k < ARRAY_SIZE(op); k++) {
			/* two files of one transaction, one step apart */
			for (j = 0; j < 2 && j <= k; j++) {
				u32 off = op[k - j].off, len = op[k - j].len;
				int ret = len ? write_at(s, &f[j], off, b, len, NOW + k) :
					  size_at(s, &f[j], off, NOW + k);

				if (ret == -EAGAIN) {
					snap(test, s, &l);
					ret = len ? write_at(s, &f[j], off, b, len,
							     NOW + k) :
						    size_at(s, &f[j], off, NOW + k);
				}
				KUNIT_ASSERT_EQ(test, ret, 0);
			}
			snap(test, s, &l);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		states += cuts_ok(test, s, base, &l);
		snaps_put(&l);
		ws_free(s);
		free(s);
		refs_dev_put(base);
	}
	printf("        # %u states\n", states);
	free(b);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * Every file of the volume, those that Windows extended without writing them
 * included: a byte past the end, then half the size. What was there, zeros
 * and the byte are read, and no other entry changes
 */
static void w1x_data_each(struct kunit *test)
{
	struct file *f = calloc(EACH_FILES, sizeof(*f));
	struct vol v[MAX_VOLS];
	u8 b = 0x77;
	u32 nv, i, k;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_dev *base = with_old(test, v[i].dev);
		struct refs_volume *vol;
		struct look before, after;
		u32 n, done = 0, tail = 0;

		KUNIT_ASSERT_NOT_NULL(test, s);
		n = pick(test, base, f, EACH_FILES, false);
		look_at(test, base, &before);
		KUNIT_ASSERT_EQ(test, refs_volume_open(base, NULL, &vol), 0);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		/* of many, some from every folder */
		for (k = 0; k < n; k += 1 + n / EACH_DONE) {
			struct model m = { .f = f[k], .now = NOW + k, .changed = true };
			u64 size = f[k].sum.size;
			int ret;

			if (size > MODEL_MAX - 2 * CS)
				continue;
			m.b = calloc(1, MODEL_MAX);
			KUNIT_ASSERT_NOT_NULL(test, m.b);
			if (size)
				content(test, vol, &f[k], m.b, (u32)size);
			m.size = size + 70001;
			m.b[size + 70000] = b;
			ret = write_at(s, &f[k], size + 70000, &b, 1, m.now);
			KUNIT_ASSERT_EQ(test, ret, 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			model_is(test, s->ov, &m);
			m.size = size / 2;
			KUNIT_ASSERT_EQ(test, size_at(s, &f[k], m.size, m.now), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			model_is(test, s->ov, &m);
			tail += f[k].sum.vdl < size;
			done++;
			free(m.b);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text));
		/* images with none */
		KUNIT_EXPECT_TRUE(test, done || !v[i].built);
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= done);
		printf("        # %s: %u files, %u not fully written\n",
		       v[i].name, done, tail);
		refs_volume_close(vol);
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
		refs_dev_put(base);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- files with checksums: the steps ---- */

/* The file with checksums of a volume, as a model with what it holds */
static bool sums_file(struct kunit *test, struct refs_dev *base, struct model *m,
		      u32 room)
{
	struct file *f = calloc(EACH_FILES, sizeof(*f));
	struct refs_volume *vol;
	u32 n, i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	memset(m, 0, sizeof(*m));
	n = pick_sums(test, base, f, EACH_FILES);
	/* one with data, or any */
	for (i = 0; i + 1 < n && !f[i].sum.size; i++)
		;
	if (n) {
		m->f = f[i];
		m->size = f[i].sum.size;
		m->b = calloc(1, room);
		KUNIT_ASSERT_TRUE(test, m->b && m->size < room);
		KUNIT_ASSERT_EQ(test, refs_volume_open(base, NULL, &vol), 0);
		if (m->size)
			content(test, vol, &m->f, m->b, (u32)m->size);
		refs_volume_close(vol);
	}
	free(f);
	return n;
}

/* A write to the file and to the model of it */
static int sums_write(struct kunit *test, struct ws *s, struct model *m, u64 off,
		      const u8 *b, u32 len, u64 now)
{
	int ret = write_at(s, &m->f, off, b, len, now);

	if (ret == -EAGAIN) {
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		ret = write_at(s, &m->f, off, b, len, now);
	}
	if (ret)
		return ret;
	memcpy(m->b + off, b, len);
	m->size = off + len > m->size ? off + len : m->size;
	m->now = now;
	m->changed = true;
	return 0;
}

static int sums_size(struct kunit *test, struct ws *s, struct model *m, u64 size,
		     u64 now)
{
	int ret = size_at(s, &m->f, size, now);

	if (ret == -EAGAIN) {
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		ret = size_at(s, &m->f, size, now);
	}
	if (ret)
		return ret;
	if (size < m->size)
		memset(m->b + size, 0, m->size - size);
	m->size = size;
	m->now = now;
	m->changed = true;
	return 0;
}

/* Commit, and the file, its rows and the volume are as they should be */
static void sums_are(struct kunit *test, struct ws *s, struct model *m,
		     const struct look *before, struct file *is, struct sums *x)
{
	struct look after;

	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	model_is(test, s->ov, m);
	sums_now(test, s->ov, &m->f, is, x);
	look_at(test, s->ov, &after);
	KUNIT_EXPECT_STREQ(test, after.c.first, before->c.first);
	KUNIT_EXPECT_EQ(test, after.c.errors, before->c.errors);
	KUNIT_EXPECT_EQ(test, after.c.warnings, before->c.warnings);
	KUNIT_EXPECT_EQ(test, after.c.read_errors, before->c.read_errors);
	free(after.text);
}

/*
 * The steps of EXP-564 and EXP-580 (F-WR-092): an append, 1 KiB and a whole
 * cluster written over each move the cluster and give it new checksums; a
 * smaller size leaves the cluster, its checksums and the bytes behind the end.
 * A larger size shows zeros there, and a write behind them makes them zeros
 */
static void w1x_sums_steps(struct kunit *test)
{
	struct file *is = calloc(1, sizeof(*is));
	struct sums *x = calloc(1, sizeof(*x)), *was = calloc(1, sizeof(*was));
	struct vol v[MAX_VOLS];
	u8 *b = malloc(CS), *d = malloc(CS);
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, is && x && was && b && d);
	memset(b, 0x3D, CS);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct refs_dev *base = with_old(test, v[i].dev);
		struct ws *s = calloc(1, sizeof(*s));
		struct look before;
		struct model m;
		u64 now = NOW;

		KUNIT_ASSERT_NOT_NULL(test, s);
		if (!sums_file(test, base, &m, MODEL_MAX)) {
			free(s);
			refs_dev_put(base);
			continue;
		}
		look_at(test, base, &before);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, 0, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, 0);
		KUNIT_EXPECT_EQ(test, x->level, 0);
		KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, 0, b, 20000, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, 1);
		KUNIT_EXPECT_EQ(test, is->sum.vdl, 20000);
		/* append, a part, a whole cluster: each time another cluster */
		for (k = 0; k < 3; k++) {
			static const u32 at[] = { 20000, 5000, 0 };
			static const u32 len[] = { 9000, 1024, CS };

			*was = *x;
			memset(b, 0x40 + k, CS);
			KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, at[k], b, len[k],
							 ++now), 0);
			sums_are(test, s, &m, &before, is, x);
			KUNIT_EXPECT_EQ(test, x->n, 1);
			KUNIT_EXPECT_NE(test, x->e[0].at, was->e[0].at);
			KUNIT_EXPECT_NE(test, x->crc[0], was->crc[0]);
		}
		/* a smaller size: the cluster stays as it is */
		*was = *x;
		KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, 10000, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, 1);
		KUNIT_EXPECT_EQ(test, x->e[0].at, was->e[0].at);
		KUNIT_EXPECT_EQ(test, x->crc[0], was->crc[0]);
		KUNIT_EXPECT_EQ(test, is->sum.size, 10000);
		KUNIT_EXPECT_EQ(test, is->sum.vdl, 10000);
		KUNIT_ASSERT_EQ(test, refs_dev_read(s->ov, x->e[0].at * BS, d, CS), 0);
		KUNIT_EXPECT_EQ(test, d[10000], 0x42);
		/* a larger one in the same cluster too */
		KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, 60000, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->e[0].at, was->e[0].at);
		KUNIT_EXPECT_EQ(test, is->sum.vdl, 10000);
		/* and what was never written becomes zeros with a write behind it */
		KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, 50000, b, 7, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_NE(test, x->e[0].at, was->e[0].at);
		KUNIT_ASSERT_EQ(test, refs_dev_read(s->ov, x->e[0].at * BS, d, CS), 0);
		KUNIT_EXPECT_TRUE(test, !memcmp(d, m.b, CS));
		/* a size of more clusters: zeros in them, with their checksums */
		*was = *x;
		KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, 2 * CS + 1, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, 3);
		KUNIT_EXPECT_EQ(test, x->level, 1);
		KUNIT_EXPECT_EQ(test, x->e[0].at, was->e[0].at);
		KUNIT_EXPECT_EQ(test, is->sum.vdl, 50007);
		memset(b, 0, CS);
		KUNIT_ASSERT_EQ(test, refs_dev_read(s->ov, x->e[2].at * BS, d, CS), 0);
		KUNIT_EXPECT_TRUE(test, !memcmp(d, b, CS));
		/* two rows have room in the record */
		KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, 2 * CS, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, 2);
		KUNIT_EXPECT_EQ(test, x->level, 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		free(before.text);
		free(m.b);
		ws_free(s);
		free(s);
		refs_dev_put(base);
	}
	free(is);
	free(x);
	free(was);
	free(b);
	free(d);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * One row per cluster up to a full page of them, also when the clusters lie in
 * one run; one more is refused before anything changes. All of them written
 * again, and the way back into the record
 */
static void w1x_sums_rows(struct kunit *test)
{
	static const u32 cut[] = { 100 * CS + 5, 100 * CS, 3 * CS, 2 * CS, 0 };
	struct file *is = calloc(1, sizeof(*is));
	struct sums *x = calloc(1, sizeof(*x));
	struct vol v[MAX_VOLS];
	u8 *b = malloc((SUM_ROWS + 1) * CS);
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, is && x && b);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look before;
		struct model m;
		u64 now = NOW;

		KUNIT_ASSERT_NOT_NULL(test, s);
		if (!sums_file(test, v[i].dev, &m, (SUM_ROWS + 1) * CS)) {
			free(s);
			continue;
		}
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, 0, ++now), 0);
		for (k = 0; k < (SUM_ROWS + 1) * CS; k++)
			b[k] = (u8)(k / CS + 1);
		KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, 0, b, 100 * CS, ++now), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, 100);
		KUNIT_EXPECT_EQ(test, x->long_rows, 0);
		KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, (u64)SUM_ROWS * CS, ++now),
				0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, SUM_ROWS);
		KUNIT_EXPECT_EQ(test, x->level, 1);
		KUNIT_EXPECT_EQ(test, sums_size(test, s, &m, (u64)SUM_ROWS * CS + 1, now),
				-EFBIG);
		untouched_since(test, s);
		KUNIT_EXPECT_EQ(test, sums_write(test, s, &m, (u64)SUM_ROWS * CS - 1, b, 2,
						 now), -EFBIG);
		untouched_since(test, s);
		KUNIT_EXPECT_EQ(test, sums_write(test, s, &m, 1ULL << 40, b, 1, now),
				-EFBIG);
		untouched_since(test, s);
		/* each one again, in one write if there is room, or in halves */
		if (v[i].built) {
			for (k = 0; k < SUM_ROWS; k += SUM_ROWS / 2)
				KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, (u64)k * CS,
								 b + CS, SUM_ROWS / 2 * CS,
								 ++now), 0);
		} else {
			KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, 0, b, SUM_ROWS * CS,
							 ++now), 0);
		}
		sums_are(test, s, &m, &before, is, x);
		KUNIT_EXPECT_EQ(test, x->n, SUM_ROWS);
		for (k = 0; k < ARRAY_SIZE(cut); k++) {
			KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, cut[k], ++now), 0);
			sums_are(test, s, &m, &before, is, x);
			KUNIT_EXPECT_EQ(test, x->n, (cut[k] + CS - 1) / CS);
			KUNIT_EXPECT_EQ(test, x->level, cut[k] > 2 * CS);
		}
		KUNIT_ASSERT_EQ(test, delete_at(s, &m.f, ++now), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		free(before.text);
		free(m.b);
		ws_free(s);
		free(s);
	}
	free(is);
	free(x);
	free(b);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* @f's rows as one of all its clusters, which lie in one run, in a page or not */
static void sums_join(struct kunit *test, struct ws *s, const struct file *f, u32 n)
{
	struct file *is = calloc(1, sizeof(*is));
	struct sums *x = calloc(1, sizeof(*x));
	u32 i, k, len = REFS_V1X_EXT_SIZE + 32 * n, tl = 0;
	struct refs_row row = { .key_len = REFS_V1X_EXT_KEY_LEN };
	struct refs_wbulk a = { .v = s->w.tx->pc->v,
				.schema = REFS_SCHEMA_STREAM_120, .root16 = 2 };
	struct data_row d;
	u8 *r = calloc(1, len), *b = malloc(BS), *at = NULL;

	KUNIT_ASSERT_TRUE(test, is && x && r && b);
	sums_now(test, s->ov, f, is, x);
	KUNIT_ASSERT_EQ(test, x->n, n);
	for (i = 1; i < n; i++)
		KUNIT_ASSERT_EQ(test, x->e[i].at, x->e[0].at + 4ULL * i);
	refs_put_le64(r + REFS_V1X_EXT_COUNT, 4ULL * n);
	refs_put_le64(r + REFS_V1X_EXT_BLOCK, x->e[0].at);
	refs_put_le32(r + 0x18, SUM_HDR);
	refs_put_le32(r + REFS_V1X_EXT_CSUM_LEN, 32 * n);
	for (i = 0; i < 4 * n; i++) {
		KUNIT_ASSERT_EQ(test, refs_dev_read(s->ov, (x->e[0].at + i) * BS, b, BS),
				0);
		refs_put_le64(r + REFS_V1X_EXT_SIZE + 8 * i, refs_crc64_nvme(b, BS));
	}
	row.key = r;
	row.val = r;
	row.val_len = len;
	/* the stream table lies in the record: both are fixed in size */
	KUNIT_ASSERT_TRUE(test, data_row(s->w.vol, is, &d));
	for (k = 0; k + d.len <= is->len && !at; k += 4)
		if (!memcmp(is->rec + k, d.val, d.len))
			at = is->rec + k;
	KUNIT_ASSERT_NOT_NULL(test, at);
	a.tsa = d.val + 0x28;
	a.tsa_len = 0x60;
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, &row, 1, at, d.len, &tl), 0);
	KUNIT_ASSERT_EQ(test, tl, d.len);
	KUNIT_ASSERT_EQ(test, row_do(s, f->dir, f->key, f->klen, is->rec, is->len, true,
				     f->flags), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	free(b);
	free(r);
	free(x);
	free(is);
}

/*
 * A row of several clusters, as Windows makes them (EXP-912 s1, the feature
 * images with 16): a cluster in its middle leaves three rows, one at its start or
 * end two, a cut one; the others keep their place and their checksums
 */
static void w1x_sums_long(struct kunit *test)
{
	static const struct {
		u32 off;	/* clusters */
		u32 len;	/* 0: the size */
	} op[] = { { 1, 1 }, { 0, 1 }, { 3, 1 }, { 1, 2 }, { 0, 4 }, { 3, 0 }, { 1, 0 },
		   { 4, 1 }, { 5, 0 } };
	struct file *is = calloc(1, sizeof(*is));
	struct sums *x = calloc(1, sizeof(*x));
	struct vol v[MAX_VOLS];
	u8 *b = malloc(5 * CS);
	u32 nv, i, k, j, windows = 0;

	KUNIT_ASSERT_TRUE(test, is && x && b);
	for (j = 0; j < 5 * CS; j++)
		b[j] = (u8)(j / 1000 + 3);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct file *f = calloc(EACH_FILES, sizeof(*f));
		struct look before;
		struct ws *s;
		struct model m;
		u64 at;
		u32 n;

		KUNIT_ASSERT_NOT_NULL(test, f);
		look_at(test, v[i].dev, &before);
		/* the first, then the second cluster of a row of two */
		for (k = 0; k < 2 && sums_file(test, v[i].dev, &m, MODEL_MAX); k++) {
			s = calloc(1, sizeof(*s));
			KUNIT_ASSERT_NOT_NULL(test, s);
			start(test, s, v[i].dev);
			if (v[i].built)
				refs_wsess_margin_use(&s->w, true);
			KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, 0, NOW), 0);
			KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, 0, b, 2 * CS, NOW), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			sums_now(test, s->ov, &m.f, is, x);
			if (x->e[1].at != x->e[0].at + 4) {
				/* no run here */
				ws_finish(s);
				ws_free(s);
				free(s);
				free(m.b);
				continue;
			}
			sums_join(test, s, &m.f, 2);
			sums_are(test, s, &m, &before, is, x);
			KUNIT_ASSERT_EQ(test, x->n, 1);
			KUNIT_ASSERT_EQ(test, x->most, 2);
			at = x->e[0].at;
			memset(b, 0xB7, CS);
			KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, k * CS, b, 100,
							 NOW + 1), 0);
			sums_are(test, s, &m, &before, is, x);
			KUNIT_EXPECT_EQ(test, x->n, 2);
			KUNIT_EXPECT_EQ(test, x->long_rows, 0);
			KUNIT_EXPECT_EQ(test, x->e[!k].at, at + 4 * !k);
			KUNIT_EXPECT_NE(test, x->e[k].at, at + 4 * k);
			KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
			ws_free(s);
			free(s);
			free(m.b);
		}
		/* those of Windows, 16 clusters in a page */
		n = pick_sums(test, v[i].dev, f, EACH_FILES);
		for (j = 0; j < n; j++) {
			sums_now(test, v[i].dev, &f[j], is, x);
			if (x->n != 1 || x->most < 6)
				continue;
			windows++;
			for (k = 0; k < ARRAY_SIZE(op); k++) {
				struct refs_volume *vol;
				struct sums *y = calloc(1, sizeof(*y));
				u32 cl = (u32)x->most, a = op[k].off, want = 0;

				KUNIT_ASSERT_NOT_NULL(test, y);
				memset(&m, 0, sizeof(m));
				m.f = f[j];
				m.size = f[j].sum.size;
				m.b = calloc(1, (cl + 5) * CS);
				KUNIT_ASSERT_NOT_NULL(test, m.b);
				KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol),
						0);
				content(test, vol, &m.f, m.b, (u32)m.size);
				refs_volume_close(vol);
				s = calloc(1, sizeof(*s));
				KUNIT_ASSERT_NOT_NULL(test, s);
				start(test, s, v[i].dev);
				if (op[k].len) {
					u32 len = op[k].len * CS;

					want = op[k].len + (a > 0) + (a + op[k].len < cl);
					KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, a * CS,
									 b, len, NOW), 0);
				} else {
					want = 1;
					KUNIT_ASSERT_EQ(test, sums_size(test, s, &m, a * CS,
									NOW), 0);
				}
				sums_are(test, s, &m, &before, is, y);
				KUNIT_EXPECT_EQ(test, y->n, want);
				/* the last row is what is left of it */
				if (op[k].len && a + op[k].len < cl)
					KUNIT_EXPECT_EQ(test, y->e[y->n - 1].at,
							x->e[0].at + 4 * (a + op[k].len));
				/* and all of it away in one step */
				KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, 0, b, CS, NOW),
						0);
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
				ws_free(s);
				free(s);
				free(m.b);
				free(y);
			}
		}
		free(before.text);
		free(f);
	}
	printf("        # %u long rows of Windows, each cut %zu ways\n", windows,
	       ARRAY_SIZE(op));
	free(is);
	free(x);
	free(b);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * A cluster whose checksum is wrong: what would keep a part of it is refused
 * with EIO before anything is written; written whole it is well again
 */
static void w1x_sums_damage(struct kunit *test)
{
	struct file *is = calloc(1, sizeof(*is));
	struct sums *x = calloc(1, sizeof(*x));
	struct vol v[MAX_VOLS];
	u8 *b = malloc(CS);
	u32 nv, i;

	KUNIT_ASSERT_TRUE(test, is && x && b);
	memset(b, 0x91, CS);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look before;
		struct refs_dev *bad;
		struct model m;
		u8 one;

		KUNIT_ASSERT_NOT_NULL(test, s);
		if (!sums_file(test, v[i].dev, &m, MODEL_MAX) || !m.size) {
			free(s);
			continue;
		}
		look_at(test, v[i].dev, &before);
		sums_now(test, v[i].dev, &m.f, is, x);
		KUNIT_ASSERT_EQ(test, ws_ov_create(v[i].dev, &bad), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(bad, x->e[0].at * BS + 9, &one, 1), 0);
		one ^= 1;
		KUNIT_ASSERT_EQ(test, refs_dev_write(bad, x->e[0].at * BS + 9, &one, 1), 0);
		start(test, s, bad);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		KUNIT_EXPECT_EQ(test, sums_write(test, s, &m, 1000, b, 10, NOW), -EIO);
		untouched(test, s);
		if (m.size < CS)
			KUNIT_EXPECT_EQ(test, sums_write(test, s, &m, m.size, b, 1, NOW),
					-EIO);
		untouched(test, s);
		/* a whole cluster asks for nothing of before */
		KUNIT_ASSERT_EQ(test, sums_write(test, s, &m, 0, b, CS, NOW), 0);
		sums_are(test, s, &m, &before, is, x);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		free(before.text);
		free(m.b);
		ws_free(s);
		free(s);
		refs_dev_put(bad);
	}
	free(is);
	free(x);
	free(b);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The kinds of change cut at every write: the data of one of the commits */
static void w1x_sums_cuts(struct kunit *test)
{
	static const struct {
		u32 off;
		u32 len;	/* 0: the size becomes @off */
	} op[] = {
		{ 0, 0 }, { 0, 100 }, { 100, 70000 }, { 200000, 5000 }, { 70000, 10 },
		{ 400000, 0 }, { 390000, 1 }, { 100000, 0 }, { 120000, 0 },
		{ 0, 2 * CS }, { 110000, 0 }, { 0, 0 },
	};
	struct vol v[MAX_VOLS];
	u32 nv, i, k, states = 0;
	u8 *b = malloc(2 * CS);

	KUNIT_ASSERT_NOT_NULL(test, b);
	memset(b, 0x5C, 2 * CS);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_dev *base;
		struct snaps l = {};
		struct look first;
		struct model m;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &first);
		if ((!v[i].built && entries(first.text) > 40) ||
		    !sums_file(test, v[i].dev, &m, MODEL_MAX)) {
			free(first.text);
			free(s);
			continue;
		}
		l.text[l.n++] = first.text;
		base = with_old(test, v[i].dev);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		for (k = 0; k < ARRAY_SIZE(op); k++) {
			int ret = op[k].len ? write_at(s, &m.f, op[k].off, b, op[k].len,
						       NOW + k) :
					      size_at(s, &m.f, op[k].off, NOW + k);

			KUNIT_ASSERT_EQ(test, ret, 0);
			snap(test, s, &l);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		states += cuts_ok(test, s, base, &l);
		snaps_put(&l);
		free(m.b);
		ws_free(s);
		free(s);
		refs_dev_put(base);
	}
	printf("        # %u states\n", states);
	free(b);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- sparse files and holes (T073) ---- */

#define ATTR_SPARSE	0x200U
#define HOLEY_MAX	(65U << 20)	/* the largest of Windows' and more */
#define MODEL_CL	(HOLEY_MAX / CS + 1)
#define HOLES		64	/* extent rows that rows_is() reads */

static int punch_at(struct ws *s, const struct file *f, u64 off, u64 len, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_punch(s->w.tx, &c, f->dir, NAME(f),
						     UNITS(f), off, len, now), 0);
}

static int flag_at(struct ws *s, const struct file *f, bool on, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_sparse(s->w.tx, &c, f->dir, NAME(f),
						      UNITS(f), on, now), 0);
}

static bool is_12(const struct ws *s)
{
	return refs_wver_key(s->w.tx->pc->v) == REFS_WVER_12;
}

/* For what was refused with @ret: after a commit it may go */
static bool again(struct kunit *test, struct ws *s, int ret)
{
	if (ret != -EAGAIN)
		return false;
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	return true;
}

struct exts {
	struct ext e[HOLES];
	u32 n;
	u32 all;	/* also those behind the last of @e */
};

static int exts_cb(void *ctx, const struct refs_row *row)
{
	struct exts *x = ctx;

	if (x->n < HOLES)
		x->e[x->n++] = (struct ext){
			refs_le64(row->val), refs_le64(row->val + REFS_V1X_EXT_COUNT),
			refs_le64(row->val + REFS_V1X_EXT_BLOCK) };
	x->all++;
	return 0;
}

/* The record of @f as it is on @dev, its summary and its extent rows */
static void sparse_now(struct kunit *test, struct refs_dev *dev, const struct file *f,
		       struct file *is, struct exts *x)
{
	struct refs_volume *vol;
	struct refs_dev *view;
	struct refs_tree t = {};
	struct data_row d;

	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	row_now(test, vol, f->dir, f, is);
	KUNIT_ASSERT_TRUE(test, data_row(vol, is, &d));
	KUNIT_ASSERT_EQ(test, refs_w1x_sum_get(d.val, d.len, &is->sum), 0);
	memset(x, 0, sizeof(*x));
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.table_id = f->dir;
	t.emb = d.val;
	t.emb_len = d.len;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, exts_cb, x, NULL), 0);
	refs_volume_close(vol);
	refs_dev_put(view);
}

/* The words of F-V1X-048 (a) and F-V1X-052 (b): all in one step */
static void sparse_is(struct kunit *test, const struct file *is, u64 size, u64 vdl,
		      u64 bytes)
{
	KUNIT_EXPECT_EQ(test, refs_le32(is->rec + SI + SI_ATTR) & ATTR_SPARSE,
			ATTR_SPARSE);
	KUNIT_EXPECT_TRUE(test, is->sum.sparse);
	KUNIT_EXPECT_EQ(test, is->sum.size, size);
	KUNIT_EXPECT_EQ(test, is->sum.alloc, (size + CS - 1) / CS * CS);
	KUNIT_EXPECT_EQ(test, is->sum.vdl, vdl);
	KUNIT_EXPECT_EQ(test, is->sum.bytes, bytes);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x40), size);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x48), bytes);
}

/*
 * What Windows did: a hole at the start of the one extent of a sparse file, a
 * larger size (F-V1X-048 (a), EXP-642), holes in plain files and a cluster
 * written back into one (F-V1X-052 (b)), 4 KiB into a hole (F-WR-092)
 */
static void w1x_sparse(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f)), *is = calloc(1, sizeof(*is));
	struct exts *x = calloc(1, sizeof(*x));
	u8 *b = malloc(11U << 20);
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	struct ext was;
	u32 nv, i, j;

	KUNIT_ASSERT_TRUE(test, f && is && x && b);
	memset(b, 0x5C, 11U << 20);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look after;
		u64 free0;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		new_name(f, 0x600, "sp.bin", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, write_at(s, f, 0, b, 11U << 20, NOW), 0);
		KUNIT_ASSERT_EQ(test, punch_at(s, f, 0, 10U << 20, NOW + 1), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		sparse_is(test, is, 11U << 20, 11U << 20, 1U << 20);
		KUNIT_EXPECT_EQ(test, x->e[0].vcn, 640);
		KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + SI_WRITE), NOW + 1);
		KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x10), NOW + 1);
		was = x->e[0];
		free0 = refs_w1x_free_pages(s->w.al1);
		KUNIT_ASSERT_EQ(test, punch_at(s, f, 10U << 20, 512 << 10, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		sparse_is(test, is, 11U << 20, 11U << 20, 512 << 10);
		if (was.n == 64) {
			KUNIT_EXPECT_EQ(test, x->all, 1);
			KUNIT_EXPECT_EQ(test, x->e[0].vcn, 672);
			KUNIT_EXPECT_EQ(test, x->e[0].n, 32);
			KUNIT_EXPECT_EQ(test, x->e[0].at, was.at + 32);
		}
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(s->w.al1), free0 + 8);
		KUNIT_ASSERT_EQ(test, size_at(s, f, 20U << 20, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		sparse_is(test, is, 20U << 20, 11U << 20, 512 << 10);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(s->w.al1), free0 + 8);
		/* 4 KiB into a hole: one cluster */
		KUNIT_ASSERT_EQ(test, write_at(s, f, 5 * CS + 8192, b, 4096, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		sparse_is(test, is, 20U << 20, 11U << 20, (512 << 10) + CS);
		KUNIT_EXPECT_EQ(test, x->e[0].vcn, 20);
		KUNIT_EXPECT_EQ(test, x->e[0].n, 4);

		/* the two plain files */
		for (j = 0; j < 2; j++) {
			u32 size = j ? 2U << 20 : 1U << 20;

			new_name(f, 0x600, j ? "plain 2" : "plain 1", 0);
			KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
			KUNIT_ASSERT_EQ(test, write_at(s, f, 0, b, size, NOW), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			sparse_now(test, s->ov, f, is, x);
			KUNIT_EXPECT_FALSE(test, is->sum.sparse);
			KUNIT_EXPECT_EQ(test, is->sum.bytes, 0);
			KUNIT_ASSERT_EQ(test, punch_at(s, f, 4 * CS, size / (j ? 2 : 4),
						       NOW), 0);
			if (j)
				KUNIT_ASSERT_EQ(test, write_at(s, f, 8 * CS, b, CS,
							       NOW), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			sparse_now(test, s->ov, f, is, x);
			sparse_is(test, is, size, size, j ? 0x110000 : 0xC0000);
			KUNIT_EXPECT_EQ(test, refs_le32(is->rec + SI + SI_ATTR), 0x220);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, "");
		KUNIT_EXPECT_EQ(test, after.c.errors, 0);
		free(after.text);
		ws_free(s);
		free(s);
	}
	free(b);
	free(x);
	free(is);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A file with holes as it should be */
struct holey {
	struct model m;
	bool sparse;
	bool kept;		/* plain again: the bytes allocated stay (1.2) */
	u8 map[MODEL_CL];	/* the clusters it has */
};

static u32 clusters(u64 size)
{
	return (u32)((size + CS - 1) / CS);
}

/* A plain file has every cluster of its size, a sparse one loses some */
static void map_size(struct holey *h, u64 size)
{
	u32 i;

	for (i = 0; i < MODEL_CL; i++)
		h->map[i] = i < clusters(size) && (h->map[i] || !h->sparse);
	h->m.size = size;
	h->kept &= size > 0;
}

static void holey_is(struct kunit *test, struct refs_dev *dev, struct holey *h)
{
	struct file *is = calloc(1, sizeof(*is));
	struct exts *x = calloc(1, sizeof(*x));
	u8 *got = malloc(h->m.size + CS), map[MODEL_CL] = {};
	struct refs_volume *vol;
	struct refs_dev *view;
	u64 bytes = 0, alloc = (u64)clusters(h->m.size) * CS;
	u32 i, k;

	KUNIT_ASSERT_TRUE(test, is && x && got);
	sparse_now(test, dev, &h->m.f, is, x);
	KUNIT_ASSERT_EQ(test, x->all, x->n);
	for (i = 0; i < x->n; i++) {
		KUNIT_ASSERT_EQ(test, (x->e[i].vcn | x->e[i].n | x->e[i].at) % 4, 0);
		for (k = 0; k < x->e[i].n / 4; k++) {
			KUNIT_ASSERT_TRUE(test, x->e[i].vcn / 4 + k < MODEL_CL);
			map[x->e[i].vcn / 4 + k]++;
		}
	}
	KUNIT_EXPECT_TRUE(test, !memcmp(map, h->map, sizeof(map)));
	for (i = 0; i < MODEL_CL; i++)
		bytes += h->map[i] * (u64)CS;
	KUNIT_EXPECT_EQ(test, is->sum.sparse, h->sparse);
	KUNIT_EXPECT_EQ(test, refs_le32(is->rec + SI + SI_ATTR) & ATTR_SPARSE,
			h->sparse ? ATTR_SPARSE : 0);
	KUNIT_EXPECT_EQ(test, is->sum.size, h->m.size);
	KUNIT_EXPECT_EQ(test, is->sum.alloc, alloc);
	KUNIT_EXPECT_EQ(test, is->sum.bytes, h->sparse || h->kept ? bytes : 0);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x40), h->m.size);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x48), h->sparse ? bytes : alloc);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	if (h->m.size) {
		content(test, vol, is, got, (u32)h->m.size);
		KUNIT_EXPECT_TRUE(test, !memcmp(got, h->m.b, h->m.size));
	}
	refs_volume_close(vol);
	refs_dev_put(view);
	free(got);
	free(x);
	free(is);
}

struct holey_op {
	u32 kind;	/* 0 write, 1 size, 2 hole, 3 the flag, 4 no flag */
	u64 off;	/* 1: the size */
	u32 len;
};

/* The operation as Linux means it, on the model */
static void holey_do(struct holey *h, const struct holey_op *op, const u8 *w)
{
	u64 end = op->off + op->len, size = h->m.size;
	u32 fc, lc;

	if (op->kind == 0) {
		memcpy(h->m.b + op->off, w, op->len);
		map_size(h, end > size ? end : size);
		for (fc = (u32)(op->off / CS); fc < clusters(end); fc++)
			h->map[fc] = 1;
	} else if (op->kind == 1) {
		if (op->off < size)
			memset(h->m.b + op->off, 0, size - op->off);
		map_size(h, op->off);
	} else if (op->kind > 2) {
		h->kept |= h->sparse && op->kind == 4 && size;
		h->sparse = op->kind == 3;
		map_size(h, size);
	} else if (op->off < size) {
		if (end > size)
			end = size;
		memset(h->m.b + op->off, 0, end - op->off);
		fc = clusters(op->off);
		lc = end == size ? clusters(size) : (u32)(end / CS);
		if (fc < lc) {
			h->sparse = true;
			h->kept = false;
			memset(h->map + fc, 0, lc - fc);
		}
	}
}

static int holey_try(struct ws *s, const struct holey *h, const struct holey_op *op,
		     const u8 *w, u64 now)
{
	return op->kind == 0 ? write_at(s, &h->m.f, op->off, w, op->len, now) :
	       op->kind == 1 ? size_at(s, &h->m.f, op->off, now) :
	       op->kind == 2 ? punch_at(s, &h->m.f, op->off, op->len, now) :
			       flag_at(s, &h->m.f, op->kind == 3, now);
}

/* @clear: also without the flag again */
static struct holey_op holey_rnd(u32 *seed, u64 size, bool clear)
{
	struct holey_op op = {};
	u32 k = rnd(seed, 12);

	op.kind = k < 4 ? 0 : k < 6 ? 1 : k < 10 ? 2 : k - 7;
	if (op.kind == 4 && !clear)
		op.kind = 3;
	if (op.kind > 2)
		return op;
	if (op.kind == 1) {
		op.off = rnd(seed, 6) ? rnd(seed, (u32)size + 300000) : 0;
	} else {
		op.off = rnd(seed, 4) ? rnd(seed, (u32)size + 1) :
			 rnd(seed, (u32)size + 300000);
		op.len = 1 + rnd(seed, rnd(seed, 2) ? 20000 : 299999);
		if (!rnd(seed, 3)) {
			op.off = op.off / CS * CS;
			op.len = clusters(op.len) * CS;
		}
	}
	return op;
}

/*
 * Writes, sizes and holes at any place and in any order, some of them in one
 * transaction, on clusters full of old content: the clusters, the sizes and
 * every byte are the model's after each commit
 */
static void w1x_sparse_model(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u8 *w = malloc(400000);
	u32 nv, i, j, k;

	KUNIT_ASSERT_NOT_NULL(test, w);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct refs_dev *base = with_old(test, v[i].dev);
		struct holey *h = calloc(3, sizeof(*h));
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after;
		u32 seed = 77 + i, ops = 0, few = 0;
		struct refs_wns_new nw;
		u64 now = NOW;

		KUNIT_ASSERT_TRUE(test, h && s);
		look_at(test, base, &before);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		for (j = 0; j < 3; j++) {
			new_name(&h[j].m.f, 0x600, j ? j > 1 ? "h c" : "h b" : "h a", 0);
			KUNIT_ASSERT_EQ(test, create_at(s, &h[j].m.f, now, &nw), 0);
			h[j].m.b = calloc(1, MODEL_MAX);
			KUNIT_ASSERT_NOT_NULL(test, h[j].m.b);
		}
		for (k = 0; k < 400; k++) {
			struct holey *y = &h[rnd(&seed, 3)];
			struct holey_op op = holey_rnd(&seed, y->m.size, is_12(s));
			int ret;

			if (op.off + op.len > MODEL_MAX)
				continue;
			for (j = 0; j < op.len && !op.kind; j++)
				w[j] = (u8)(j * 31 + k + 1) | 1;
			now++;
			ret = holey_try(s, y, &op, w, now);
			if (ret == -EAGAIN) {
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				ret = holey_try(s, y, &op, w, now);
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			holey_do(y, &op, w);
			ops++;
			if (rnd(&seed, 4))
				continue;
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			few++;
			for (j = 0; j < 3; j++)
				holey_is(test, s->ov, &h[j]);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		for (j = 0; j < 3; j++)
			holey_is(test, s->ov, &h[j]);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text) + 3);
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= 1);
		KUNIT_EXPECT_TRUE(test, ops > 300);
		printf("        # %s: %u changes, %u commits\n", v[i].name, ops, few);
		free(before.text);
		free(after.text);
		for (j = 0; j < 3; j++)
			free(h[j].m.b);
		ws_free(s);
		free(s);
		free(h);
		refs_dev_put(base);
	}
	free(w);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * The flag alone and without it again (F-V1X-052 (b), EXP-912, EXP-913: files of
 * 200,000 bytes): the words, the extents that stay, the holes that get clusters
 * on 1.2, which read as zeros over old content; 1.1 cannot clear it. A stream
 * table in a page of which every row becomes another
 */
static void w1x_sparse_flag(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f)), *is = calloc(1, sizeof(*is));
	struct exts *x = calloc(1, sizeof(*x)), *y = calloc(1, sizeof(*y));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u8 *b = malloc(16 * CS);
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, f && is && x && y && b);
	memset(b, 0x5C, 16 * CS);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct refs_dev *base = with_old(test, v[i].dev);
		struct holey *h = calloc(2, sizeof(*h));
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after;

		KUNIT_ASSERT_TRUE(test, s && h);
		look_at(test, base, &before);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		new_name(f, 0x600, "flag", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, write_at(s, f, 0, b, 200000, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		/* plain already */
		KUNIT_EXPECT_EQ(test, flag_at(s, f, false, NOW + 1),
				is_12(s) ? 0 : -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, s->w.tx->ndirty, 0);
		sparse_now(test, s->ov, f, is, x);
		KUNIT_ASSERT_EQ(test, flag_at(s, f, true, NOW + 1), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, y);
		sparse_is(test, is, 200000, 200000, 0x40000);
		KUNIT_EXPECT_EQ(test, refs_le32(is->rec + SI + SI_ATTR), 0x220);
		KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + SI_WRITE), NOW);
		KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x10), NOW + 1);
		KUNIT_EXPECT_TRUE(test, !memcmp(x, y, sizeof(*x)));
		KUNIT_EXPECT_EQ(test, flag_at(s, f, true, NOW + 2), 0);
		KUNIT_EXPECT_EQ(test, s->w.tx->ndirty, 0);
		if (!is_12(s)) {
			KUNIT_EXPECT_EQ(test, flag_at(s, f, false, NOW + 1),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, s->w.tx->ndirty, 0);
			goto done;
		}
		for (k = 0; k < 2; k++) {
			if (k) {
				KUNIT_ASSERT_EQ(test, punch_at(s, f, CS, CS, NOW), 0);
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				sparse_now(test, s->ov, f, is, y);
				sparse_is(test, is, 200000, 200000, 0x30000);
			}
			KUNIT_ASSERT_EQ(test, flag_at(s, f, false, NOW + 3), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			sparse_now(test, s->ov, f, is, y);
			KUNIT_EXPECT_FALSE(test, is->sum.sparse);
			KUNIT_EXPECT_EQ(test, is->sum.bytes, 0x40000);
			KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x48), 0x40000);
			KUNIT_EXPECT_EQ(test, refs_le32(is->rec + SI + SI_ATTR), 0x20);
		}

		/* two files in turns, a hole in each run, and the holes filled */
		for (k = 0; k < 2; k++) {
			new_name(&h[k].m.f, 0x600, k ? "turn b" : "turn a", 0);
			h[k].m.b = calloc(1, MODEL_MAX);
			KUNIT_ASSERT_NOT_NULL(test, h[k].m.b);
			KUNIT_ASSERT_EQ(test, create_at(s, &h[k].m.f, NOW, &nw), 0);
		}
		for (k = 0; k < 10; k++) {
			struct holey_op op = { 0, k / 2 * 3 * CS, 3 * CS };

			KUNIT_ASSERT_EQ(test, holey_try(s, &h[k % 2], &op, b, NOW), 0);
			holey_do(&h[k % 2], &op, b);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		for (k = 0; k < 5; k++) {
			struct holey_op op = { 2, (k * 3 + 1) * CS, CS };

			KUNIT_ASSERT_EQ(test, holey_try(s, h, &op, b, NOW), 0);
			holey_do(h, &op, b);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		holey_is(test, s->ov, h);
		/* what is free below the holes goes to another file */
		sparse_now(test, s->ov, &h[0].m.f, is, x);
		for (k = 0, y->n = 0; k < 300; k++) {
			KUNIT_ASSERT_EQ(test, write_at(s, f, (u64)(k + 4) * CS, b, CS,
						       NOW), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			sparse_now(test, s->ov, f, is, y);
			if (y->e[y->n - 1].at + y->e[y->n - 1].n == x->e[1].at)
				break;
		}
		KUNIT_ASSERT_EQ(test, size_at(s, f, (u64)(k + 4) * CS, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_ASSERT_EQ(test, flag_at(s, &h[0].m.f, false, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		holey_do(h, &(struct holey_op){ .kind = 4 }, b);
		for (k = 0; k < 2; k++) {
			holey_is(test, s->ov, &h[k]);
			free(h[k].m.b);
		}
		sparse_now(test, s->ov, &h[0].m.f, is, x);
		printf("        # %s: %u rows after the holes, %u clusters below\n",
		       v[i].name, x->all, k);
		KUNIT_EXPECT_TRUE(test, x->all == 5 || !v[i].built);
done:
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
		free(h);
		refs_dev_put(base);
	}
	free(b);
	free(y);
	free(x);
	free(is);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * A hole that makes one row too many is refused with nothing changed, the one
 * before it is made; holes that free nothing leave a file as it is
 */
static void w1x_sparse_limits(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f)), *is = calloc(1, sizeof(*is));
	struct exts *x = calloc(1, sizeof(*x));
	u8 *b = malloc(4U << 20);
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, f && is && x && b);
	memset(b, 0x5C, 4U << 20);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look after;
		u32 n = 2 * EXTENTS + 4;
		int ret;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		new_name(f, 0x600, "limit", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, write_at(s, f, 0, b, 3 * CS, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		/* nothing, then behind the end, then a part of one cluster */
		KUNIT_EXPECT_EQ(test, punch_at(s, f, 0, 0, NOW + 1), -EINVAL);
		KUNIT_EXPECT_EQ(test, punch_at(s, f, 3 * CS, CS, NOW + 1), 0);
		KUNIT_EXPECT_EQ(test, punch_at(s, f, 1ULL << 62, CS, NOW + 1), 0);
		KUNIT_ASSERT_EQ(test, s->w.tx->ndirty, 0);
		KUNIT_ASSERT_EQ(test, punch_at(s, f, 10, CS, NOW + 1), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		KUNIT_EXPECT_FALSE(test, is->sum.sparse);
		KUNIT_EXPECT_EQ(test, refs_le32(is->rec + SI + SI_ATTR), ATTR_ARCHIVE);
		KUNIT_EXPECT_EQ(test, is->sum.bytes, 0);
		KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + SI_WRITE), NOW + 1);

		KUNIT_ASSERT_EQ(test, size_at(s, f, (u64)n * CS, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		for (k = 1, ret = 0; !ret && k < n - 1; k += 2) {
			do
				ret = punch_at(s, f, (u64)k * CS, CS, NOW);
			while (again(test, s, ret));
		}
		KUNIT_EXPECT_EQ(test, ret, -EFBIG);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, punch_at(s, f, (u64)(k - 2) * CS, CS, NOW), -EFBIG);
		untouched_since(test, s);
		sparse_now(test, s->ov, f, is, x);
		KUNIT_EXPECT_EQ(test, x->all, EXTENTS);
		/* at the start of a row no row comes */
		KUNIT_EXPECT_EQ(test, punch_at(s, f, 0, CS, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		KUNIT_EXPECT_EQ(test, x->all, EXTENTS - 1);
		KUNIT_EXPECT_EQ(test, punch_at(s, f, CS, (u64)n * CS, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		sparse_is(test, is, (u64)n * CS, 3 * CS, 0);
		KUNIT_EXPECT_EQ(test, x->all, 0);
		/* far away: the hole before it is not walked */
		KUNIT_EXPECT_EQ(test, write_at(s, f, (1ULL << 60) + 9, b, 1, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		sparse_now(test, s->ov, f, is, x);
		sparse_is(test, is, (1ULL << 60) + 10, (1ULL << 60) + 10, CS);
		KUNIT_EXPECT_EQ(test, x->all, 1);
		/* zeros for all of it are more than one transaction holds */
		KUNIT_EXPECT_EQ(test, flag_at(s, f, false, NOW),
				is_12(s) ? -EFBIG : -EOPNOTSUPP);
		untouched_since(test, s);
		KUNIT_EXPECT_EQ(test, size_at(s, f, 5, NOW), 0);
		KUNIT_EXPECT_EQ(test, write_at(s, f, REFS_WSESS_BOUND_DATA + 2 * CS, b, 1,
					       NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, flag_at(s, f, false, NOW),
				is_12(s) ? -EFBIG : -EOPNOTSUPP);
		untouched_since(test, s);
		/* a cluster less may be done, or finds no room */
		KUNIT_EXPECT_EQ(test, size_at(s, f, 0, NOW), 0);
		KUNIT_EXPECT_EQ(test, write_at(s, f, REFS_WSESS_BOUND_DATA, b, 1, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		ret = flag_at(s, f, false, NOW);
		KUNIT_EXPECT_TRUE(test, is_12(s) ? !ret || ret == -ENOSPC :
						   ret == -EOPNOTSUPP);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		/* the listing reads every byte */
		KUNIT_EXPECT_EQ(test, size_at(s, f, 5, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, "");
		KUNIT_EXPECT_EQ(test, after.c.errors, 0);
		free(after.text);
		ws_free(s);
		free(s);
	}
	free(b);
	free(x);
	free(is);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * Holes and writes into them cut at every write: whole clusters, so nothing of
 * the commit before is written over and every state is that of one commit
 */
static void w1x_sparse_cuts(struct kunit *test)
{
	/* the last ones on 1.2 only */
	static const struct holey_op op[] = {
		{ 0, 0, 12 * CS }, { 2, 2 * CS, 2 * CS }, { 2, 6 * CS, CS },
		{ 2, 8 * CS, CS }, { 0, 3 * CS + 5, 100 }, { 2, 10 * CS, 2 * CS },
		{ 1, 30 * CS, 0 }, { 0, 20 * CS + 7, 70000 }, { 0, 6 * CS, CS },
		{ 1, 9 * CS, 0 }, { 2, 0, 9 * CS }, { 0, 4 * CS, 9 }, { 3, 0, 0 },
		{ 4, 0, 0 }, { 3, 0, 0 }, { 2, CS, 4 * CS }, { 1, 30 * CS, 0 }, { 4, 0, 0 },
	};
	struct file *f = calloc(1, sizeof(*f));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, k, states = 0;
	struct holey *h;
	u8 *b = malloc(12 * CS);

	KUNIT_ASSERT_TRUE(test, f && b);
	memset(b, 0x5C, 12 * CS);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_dev *base;
		struct snaps l = {};
		struct look first;

		h = calloc(1, sizeof(*h));
		KUNIT_ASSERT_TRUE(test, s && h);
		look_at(test, v[i].dev, &first);
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			free(h);
			free(s);
			continue;
		}
		l.text[l.n++] = first.text;
		base = with_old(test, v[i].dev);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		new_name(&h->m.f, 0x600, "cut holes", 0);
		h->m.b = calloc(1, MODEL_MAX);
		KUNIT_ASSERT_NOT_NULL(test, h->m.b);
		KUNIT_ASSERT_EQ(test, create_at(s, &h->m.f, NOW, &nw), 0);
		for (k = 0; k < ARRAY_SIZE(op) - (is_12(s) ? 0 : 5); k++) {
			KUNIT_ASSERT_EQ(test, holey_try(s, h, &op[k], b, NOW + k), 0);
			holey_do(h, &op[k], b);
			snap(test, s, &l);
			holey_is(test, s->ov, h);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		states += cuts_ok(test, s, base, &l);
		snaps_put(&l);
		free(h->m.b);
		free(h);
		ws_free(s);
		free(s);
		refs_dev_put(base);
	}
	printf("        # %u states\n", states);
	free(b);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * The sparse files of Windows: the bytes and the clusters each has are the
 * model's before, after a hole, a write into it and a smaller size; a file
 * with checksums is refused, and no other entry changes
 */
static void w1x_sparse_each(struct kunit *test)
{
	struct file *f = calloc(EACH_FILES, sizeof(*f));
	struct vol v[MAX_VOLS];
	u8 *b = malloc(70000);
	u32 nv, i, j, k;

	KUNIT_ASSERT_TRUE(test, f && b);
	memset(b, 0x5C, 70000);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct exts *x = calloc(1, sizeof(*x));
		struct refs_dev *base = with_old(test, v[i].dev);
		struct walk w = { .f = f, .max = EACH_FILES, .sparse = true };
		struct look before, after;
		u32 done = 0;

		KUNIT_ASSERT_TRUE(test, s && x);
		KUNIT_ASSERT_EQ(test, refs_volume_open(base, NULL, &w.vol), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_iter(w.vol, dir_cb, &w), 0);
		look_at(test, base, &before);
		start(test, s, base);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		for (k = 0; k < w.n; k++) {
			u64 size = f[k].sum.size, half = size / 2 / CS * CS;
			const struct holey_op op[] = {
				{ 2, half + 10, 2 * CS }, { 0, half + CS / 2, 70000 },
				{ 1, half + 100, 0 }, { 0, size, 5 } };
			struct holey *h = calloc(1, sizeof(*h));

			sparse_now(test, base, &f[k], &h->m.f, x);
			if (size > HOLEY_MAX - 3 * CS || x->n < x->all) {
				free(h);
				continue;
			}
			h->sparse = true;
			h->m.size = size;
			h->m.b = calloc(1, HOLEY_MAX);
			KUNIT_ASSERT_NOT_NULL(test, h->m.b);
			if (size)
				content(test, w.vol, &f[k], h->m.b, (u32)size);
			for (j = 0; j < x->n; j++)
				memset(h->map + x->e[j].vcn / 4, 1, x->e[j].n / 4);
			for (j = 0; j < ARRAY_SIZE(op); j++) {
				KUNIT_ASSERT_EQ(test, holey_try(s, h, &op[j], b,
								NOW + j), 0);
				holey_do(h, &op[j], b);
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				holey_is(test, s->ov, h);
			}
			done++;
			free(h->m.b);
			free(h);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_TRUE(test, after.c.warnings <= before.c.warnings);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text));
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= done);
		KUNIT_EXPECT_TRUE(test, done || !v[i].built);
		printf("        # %s: %u of %u sparse files\n", v[i].name, done, w.n);
		refs_volume_close(w.vol);
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
		free(x);
		refs_dev_put(base);
	}
	free(b);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- named streams on 1.2 (T075) ---- */

#define STREAM_MAX	131072U
#define PARTS		40
#define STREAMS		100	/* of one file */

static int stream_at(struct ws *s, const struct file *f, const u8 *name, u16 units,
		     const u8 *b, u32 len, u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_stream_write(s->w.tx, &c, f->dir, NAME(f),
							    UNITS(f), name, units, b,
							    len, now), len);
}

static int unstream_at(struct ws *s, const struct file *f, const u8 *name, u16 units,
		       u64 now)
{
	struct refs_wns_ctx c;

	refs_wsess_ctx(&s->w, &c);
	return refs_wsess_done(&s->w, refs_wns_stream_delete(s->w.tx, &c, f->dir,
							     NAME(f), UNITS(f), name,
							     units, now), 0);
}

/* The attribute rows of a record, and the leaves they are in */
struct arows {
	struct {
		u8 key[8 + 4 + 510];
		u16 klen;
		u8 *val;
		u32 vlen;
		u16 flags;
	} r[1 + STREAMS * 34];
	u32 n;
	u32 level;
	u32 pages;	/* below the record's root */
	u32 leaves;
	u32 in[STREAMS * 34];	/* rows of each leaf */
	u64 says_pages;
	u64 says_rows;
};

static void arows_walk(struct kunit *test, struct refs_volume *vol, u64 dir,
		       struct refs_page *pg, struct arows *a)
{
	u32 i;

	for (i = 0; i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_page *sub;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		if (pg->level) {
			KUNIT_ASSERT_EQ(test, refs_pageref_parse
					(row.val, row.val_len, row.val_len,
					 vol->vbr.clusters_per_page, &ref), 0);
			KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc, &vol->cmap, &ref,
							     dir, REFS_PAGE_ANY_DIR,
							     &sub), 0);
			KUNIT_EXPECT_EQ(test, sub->level, pg->level - 1);
			a->pages++;
			arows_walk(test, vol, dir, sub, a);
			refs_page_put(sub);
			continue;
		}
		KUNIT_ASSERT_TRUE(test, a->n < ARRAY_SIZE(a->r) &&
				  row.key_len <= sizeof(a->r->key));
		memcpy(a->r[a->n].key, row.key, row.key_len);
		a->r[a->n].klen = row.key_len;
		a->r[a->n].flags = row.flags;
		a->r[a->n].vlen = row.val_len;
		a->r[a->n].val = malloc(row.val_len + 1);
		KUNIT_ASSERT_NOT_NULL(test, a->r[a->n].val);
		memcpy(a->r[a->n++].val, row.val, row.val_len);
	}
	if (!pg->level)
		a->in[a->leaves++] = pg->nrows;
}

/* The rows of record @f as it is on @vol; free with arows_put() */
static struct arows *arows_of(struct kunit *test, struct refs_volume *vol,
			      const struct file *f)
{
	struct refs_page *pg = calloc(1, sizeof(*pg));
	struct arows *a = calloc(1, sizeof(*a));

	KUNIT_ASSERT_TRUE(test, pg && a);
	KUNIT_ASSERT_EQ(test, refs_node_embedded(pg, f->rec, f->len, f->dir,
						 REFS_PAGE_V1X), 0);
	a->level = pg->level;
	a->says_pages = refs_le64(f->rec + 0x18);
	a->says_rows = refs_le64(f->rec + 0x20);
	arows_walk(test, vol, f->dir, pg, a);
	refs_page_put(pg);
	return a;
}

static void arows_put(struct arows *a)
{
	while (a->n)
		free(a->r[--a->n].val);
	free(a);
}

/* Stream row @i and those behind it are one stream: its parts and its name */
static u32 stream_parts(const struct arows *a, u32 i, const u8 **name, u16 *units)
{
	u32 k = i;

	if (refs_le16(a->r[i].key + 8) != 0xB0)
		return 0;
	while (k < a->n && a->r[k].klen == a->r[i].klen &&
	       !memcmp(a->r[k].key + 8, a->r[i].key + 8, a->r[i].klen - 8))
		k++;
	*name = a->r[i].key + 12;
	*units = (a->r[i].klen - 12) / 2;
	return k - i;
}

/* The bytes of a stream of @f into @b, which has room; its size */
static u32 stream_get(struct kunit *test, struct refs_volume *vol, const struct file *f,
		      const u8 *name, u16 units, u8 *b)
{
	struct refs_recval rv = { .val = (u8 *)f->rec, .len = f->len, .holder = f->dir };
	struct refs_stream *s;
	u32 done, off = 0;

	KUNIT_ASSERT_EQ(test, refs_record_parse(f->rec, f->len, REFS_REC_FILE, &rv.rec),
			0);
	KUNIT_ASSERT_EQ(test, refs_stream_open_rec(vol, &rv, REFS_S_NAMED, name, units,
						   &s), 0);
	do {
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, off, b + off,
						       STREAM_MAX - off, &done), 0);
		off += done;
	} while (done && off < STREAM_MAX);
	refs_stream_close(s);
	return off;
}

/* Files with a named stream, up to @max */
struct streamed {
	struct refs_volume *vol;
	struct file *f;
	u32 n;
	u32 max;
	u64 dir;
};

static int has_stream_cb(void *ctx, const struct refs_row *row)
{
	*(bool *)ctx |= row->key_len > 12 && refs_le16(row->key + 8) == 0xB0;
	return 0;
}

static int streamed_row_cb(void *ctx, const struct refs_row *row)
{
	struct streamed *w = ctx;
	struct file *f = &w->f[w->n];
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .table_id = w->dir, .emb = row->val,
			       .emb_len = row->val_len };
	bool has = false;

	if (row->key_len < 6 || refs_le32(row->key) != (0x10000 | NAME_KEY) ||
	    row->val_len != REFS_W1X_REC_LEN || w->n == w->max ||
	    refs_tree_iter(&t, has_stream_cb, &has, NULL) || !has)
		return 0;
	f->dir = w->dir;
	memcpy(f->key, row->key, row->key_len);
	f->klen = row->key_len;
	memcpy(f->rec, row->val, row->val_len);
	f->len = row->val_len;
	w->n++;
	return 0;
}

static int streamed_dir_cb(void *ctx, const struct refs_object *o)
{
	struct streamed *w = ctx;
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .root = &o->root, .table_id = o->id };

	if (o->id < 0x600)
		return 0;
	w->dir = o->id;
	return refs_tree_iter(&t, streamed_row_cb, w, NULL);
}

/*
 * Every named stream of Windows' own 1.2 volumes: the rows are those the writer
 * makes of its name and bytes; and a new file that gets the same streams has a
 * record of the same rows, levels and counters
 */
static void w1x_stream_windows(struct kunit *test)
{
	struct file *f = calloc(EACH_FILES, sizeof(*f)), *is = calloc(1, sizeof(*is));
	u8 *b = malloc(STREAM_MAX), *buf = malloc(160 * 1024);
	struct refs_row rows[PARTS];
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, j, k, m;

	KUNIT_ASSERT_TRUE(test, f && is && b && buf);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_volume *vol, *now;
		struct streamed w = { .f = f, .max = EACH_FILES };
		u32 all = 0, big = 0, same = 0, made = 0;
		struct look before, after;

		KUNIT_ASSERT_NOT_NULL(test, s);
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		w.vol = vol;
		KUNIT_ASSERT_EQ(test, refs_obj_iter(vol, streamed_dir_cb, &w), 0);
		if (refs_wver_key(&vol->vbr) != REFS_WVER_12 || !w.n) {
			refs_volume_close(vol);
			free(s);
			continue;
		}
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		for (j = 0; j < w.n; j++) {
			struct arows *a = arows_of(test, vol, &f[j]), *c;
			struct file to;
			char say[600] = "";
			const u8 *name;
			u16 units;
			u32 n, len;
			char nm[24];

			snprintf(nm, sizeof(nm), "again %u", j);
			new_name(&to, 0x600, nm, 0);
			KUNIT_ASSERT_EQ(test, create_at(s, &to, NOW, &nw), 0);
			for (k = 0; k < a->n; k += n ? n : 1) {
				n = stream_parts(a, k, &name, &units);
				if (!n)
					continue;
				len = stream_get(test, vol, &f[j], name, units, b);
				KUNIT_ASSERT_EQ(test, refs_wres_stream_rows
						(&vol->vbr, name, units, b, len, false,
						 rows, PARTS, &m, buf, 160 * 1024), 0);
				KUNIT_ASSERT_EQ(test, m, n);
				/* Windows' slack behind no bytes (F-STRM-018) */
				m = a->r[k].vlen - rows[0].val_len;
				if (!len && (m == 8 || m == 16)) {
					refs_put_le32(a->r[k].key, rows[0].val_len);
					a->r[k].vlen = rows[0].val_len;
				}
				for (m = 0; m < n; m++) {
					KUNIT_EXPECT_EQ(test, rows[m].key_len,
							a->r[k + m].klen);
					KUNIT_EXPECT_TRUE(test, !memcmp(rows[m].key,
									a->r[k + m].key,
									rows[m].key_len));
					KUNIT_EXPECT_EQ(test, rows[m].val_len,
							a->r[k + m].vlen);
					/* the builder's values are not Windows' */
					KUNIT_EXPECT_TRUE(test, v[i].built ||
							  !memcmp(rows[m].val,
								  a->r[k + m].val,
								  rows[m].val_len));
					KUNIT_EXPECT_EQ(test, rows[m].flags,
							a->r[k + m].flags);
				}
				all++;
				big = n > big ? n : big;
				m = stream_at(s, &to, name, units, b, len, NOW);
				if (m == (u32)-EAGAIN) {
					KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
					m = stream_at(s, &to, name, units, b, len, NOW);
				}
				KUNIT_ASSERT_EQ(test, (int)m, 0);
			}
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &now), 0);
			row_now(test, now, 0x600, &to, is);
			c = arows_of(test, now, is);
			KUNIT_EXPECT_EQ(test, c->n, a->n);
			KUNIT_EXPECT_EQ(test, c->says_pages, c->pages);
			KUNIT_EXPECT_EQ(test, c->says_rows, c->level ? c->n : 0);
			made++;
			m = c->level == a->level && c->leaves == a->leaves &&
			    !memcmp(c->in, a->in, a->leaves * sizeof(a->in[0]));
			same += m;
			if (!m) {
				for (k = 0; k < a->leaves && k < 14; k++)
					snprintf(say + strlen(say), 16, " %u", a->in[k]);
				snprintf(say + strlen(say), 16, ", ours");
				for (k = 0; k < c->leaves && k < 14; k++)
					snprintf(say + strlen(say), 16, " %u", c->in[k]);
				printf("        # %u rows, level %u with leaves of%s\n",
				       a->n, a->level, say);
			}
			refs_volume_close(now);
			arows_put(c);
			arows_put(a);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		printf("        # %s: %u files, %u streams, up to %u rows; %u of %u as Windows'\n",
		       v[i].name, w.n, all, big, same, made);
		free(before.text);
		free(after.text);
		refs_volume_close(vol);
		ws_free(s);
		free(s);
	}
	free(buf);
	free(b);
	free(is);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A file with holes and streams as it should be */
#define NNAMES	6
struct streamy {
	struct holey h;
	struct {
		u8 name[2 * 255];
		u16 units;
		bool there;
		u32 len;
		u8 *b;
	} s[NNAMES];
};

static void streamy_new(struct kunit *test, struct streamy *y, const char *name)
{
	static const u16 units[NNAMES] = { 1, 3, 10, 100, 255, 6 };
	u32 i, k;

	new_name(&y->h.m.f, 0x600, name, 0);
	y->h.m.b = calloc(1, MODEL_MAX);
	KUNIT_ASSERT_NOT_NULL(test, y->h.m.b);
	for (i = 0; i < NNAMES; i++) {
		y->s[i].units = units[i];
		/*
		 * sorted by the upcased name (F-V1X-043): i, H, O, v (long),
		 * C with an umlaut, J; by code units it is another order
		 */
		for (k = 0; k < units[i]; k++)
			y->s[i].name[2 * k] = (u8)((i % 2 ? 'A' : 'a') +
						   (i * 7 + k) % 26);
		if (i == 4)
			y->s[i].name[0] = 0xE4;
		y->s[i].b = calloc(1, STREAM_MAX);
		KUNIT_ASSERT_NOT_NULL(test, y->s[i].b);
	}
}

static void streamy_free(struct streamy *y)
{
	u32 i;

	free(y->h.m.b);
	for (i = 0; i < NNAMES; i++)
		free(y->s[i].b);
}

/* Every stream and no other; the record's counters; then its data */
static void streamy_is(struct kunit *test, struct refs_dev *dev, struct streamy *y)
{
	struct file *is = calloc(1, sizeof(*is));
	u8 *b = malloc(STREAM_MAX);
	struct refs_volume *vol;
	struct refs_dev *view;
	struct arows *a;
	u32 i, k, n = 0, parts;
	const u8 *name;
	u16 units;

	KUNIT_ASSERT_TRUE(test, is && b);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	row_now(test, vol, y->h.m.f.dir, &y->h.m.f, is);
	a = arows_of(test, vol, is);
	KUNIT_EXPECT_EQ(test, a->says_pages, a->pages);
	KUNIT_EXPECT_EQ(test, a->says_rows, a->level ? a->n : 0);
	for (k = 0; k < a->n; k += parts ? parts : 1) {
		parts = stream_parts(a, k, &name, &units);
		n += !!parts;
	}
	arows_put(a);
	for (i = 0; i < NNAMES; i++) {
		if (!y->s[i].there)
			continue;
		n--;
		KUNIT_EXPECT_EQ(test, stream_get(test, vol, is, y->s[i].name,
						 y->s[i].units, b), y->s[i].len);
		KUNIT_EXPECT_TRUE(test, !memcmp(b, y->s[i].b, y->s[i].len));
	}
	KUNIT_EXPECT_EQ(test, n, 0);
	refs_volume_close(vol);
	refs_dev_put(view);
	free(b);
	free(is);
	holey_is(test, dev, &y->h);
}

/* Stream @k gets @len bytes, U32_MAX: it goes */
static int streamy_try(struct ws *s, struct streamy *y, u32 k, u32 len, u8 mark, u64 now)
{
	u8 *b = malloc(STREAM_MAX + 1);
	u32 i;
	int ret;

	if (!b)
		return -ENOMEM;
	for (i = 0; i < len && i <= STREAM_MAX; i++)
		b[i] = (u8)(i * 13 + mark + (i >> 8)) | 1;
	ret = len == U32_MAX ?
	      unstream_at(s, &y->h.m.f, y->s[k].name, y->s[k].units, now) :
	      stream_at(s, &y->h.m.f, y->s[k].name, y->s[k].units, b, len, now);
	if (!ret) {
		y->s[k].there = len != U32_MAX;
		y->s[k].len = len == U32_MAX ? 0 : len;
		memcpy(y->s[k].b, b, y->s[k].len);
	}
	free(b);
	return ret;
}

/* All streams of @y are there */
static bool streamy_full(const struct streamy *y)
{
	u32 i;

	for (i = 0; i < NNAMES && y->s[i].there; i++)
		;
	return i == NNAMES;
}

/*
 * Streams that come, change and go in files whose data is written, sized and
 * punched, whose rows move into pages with them, and that get other names.
 * A file with all of them goes now and then, and comes back without.
 */
static void w1x_stream_model(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u8 *w = malloc(400000);
	u32 nv, i, j, k;

	KUNIT_ASSERT_NOT_NULL(test, w);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct refs_dev *base = with_old(test, v[i].dev);
		struct streamy *y = calloc(2, sizeof(*y));
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after;
		const struct ws_op mk = { .kind = WS_MKDIR, .path = "/other", .via = -1 };
		u32 seed = 99 + i, ops = 0, few = 0, puts = 0, big = 0, moves,
		    again_new = 0;
		struct refs_wns_new nw;
		u64 now = NOW, dir, free0;

		KUNIT_ASSERT_TRUE(test, y && s);
		start(test, s, base);
		if (!is_12(s)) {
			KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
			goto next;
		}
		free0 = 0;
		moves = 0;
		look_at(test, base, &before);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		KUNIT_ASSERT_EQ(test, ws_do(s, &mk), 0);
		for (j = 0; j < 3; j++)
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		dir = dir_of(test, s, "/other");
		free0 = refs_w1x_free_pages(s->w.al1);
		for (j = 0; j < 2; j++) {
			streamy_new(test, &y[j], j ? "str b" : "str a");
			KUNIT_ASSERT_EQ(test, create_at(s, &y[j].h.m.f, now, &nw), 0);
		}
		for (k = 0; k < 500; k++) {
			struct streamy *x = &y[rnd(&seed, 2)];
			struct holey_op op = holey_rnd(&seed, x->h.m.size, true);
			u32 what = rnd(&seed, 8), len = 0, n = rnd(&seed, NNAMES);
			int ret;

			if (!rnd(&seed, 12)) {
				/* another name, here or in another folder */
				bool out = x->h.m.f.dir == 0x600;
				const char *old = x == y ? "str a" : "str b";
				char from[40], to[40];

				snprintf(from, sizeof(from), "%s/%s", out ? "" : "/other",
					 old);
				snprintf(to, sizeof(to), "%s/%s", out ? "/other" : "",
					 old);
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				KUNIT_ASSERT_EQ(test, core_move(test, s, from, to, ++now),
						0);
				name_row(&x->h.m.f, out ? dir : 0x600, old, 1);
				moves++;
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				streamy_is(test, s->ov, x);
			}
			/* ws_do() sets it back */
			if (v[i].built)
				refs_wsess_margin_use(&s->w, true);
			if (what > 4 && op.off + op.len > MODEL_MAX)
				continue;
			for (j = 0; j < op.len && !op.kind && what > 4; j++)
				w[j] = (u8)(j * 31 + k + 1) | 1;
			now++;
			if (what < 4)
				len = rnd(&seed, 3) ? rnd(&seed, 3) ?
				      rnd(&seed, 300) : rnd(&seed, 9000) :
				      rnd(&seed, 4) ? rnd(&seed, 40000) :
				      rnd(&seed, STREAM_MAX + 1);
			else if (!x->s[n].there)
				what = 5;
			else
				len = U32_MAX;
			if (streamy_full(x)) {
				u64 at;

				do {
					ret = delete_at(s, &x->h.m.f, now);
				} while (again(test, s, ret));
				KUNIT_ASSERT_EQ(test, ret, 0);
				for (j = 0; j < 3; j++)
					KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				at = x->h.m.f.dir;
				streamy_free(x);
				memset(x, 0, sizeof(*x));
				streamy_new(test, x, x == y ? "str a" : "str b");
				new_name(&x->h.m.f, at, x == y ? "str a" : "str b", 0);
				KUNIT_ASSERT_EQ(test, create_at(s, &x->h.m.f, now, &nw), 0);
				again_new++;
				continue;
			}
			do {
				ret = what < 5 ? streamy_try(s, x, n, len, (u8)k, now) :
				      holey_try(s, &x->h, &op, w, now);
			} while (again(test, s, ret));
			if (what > 4 && !ret)
				holey_do(&x->h, &op, w);
			if (what > 4 && op.off + op.len > MODEL_MAX)
				continue;
			big += ret == -EFBIG;
			KUNIT_ASSERT_TRUE(test, !ret || (what < 5 && ret == -EFBIG));
			ops++;
			puts += what < 4;
			if (rnd(&seed, 3))
				continue;
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			few++;
			for (j = 0; j < 2; j++)
				streamy_is(test, s->ov, &y[j]);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (j = 0; j < 2; j++)
			streamy_is(test, s->ov, &y[j]);
		/* the second one goes, with every page it had */
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text) + 3);
		free(after.text);
		KUNIT_ASSERT_EQ(test, delete_at(s, &y[1].h.m.f, now), 0);
		for (j = 0; j < 3; j++)
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (j = 0; j < NNAMES; j++)
			while (y[0].s[j].there)
				KUNIT_ASSERT_TRUE(test, !(k = streamy_try(s, y, j, U32_MAX, 0,
									  now)) ||
						  again(test, s, k));
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		streamy_is(test, s->ov, &y[0]);
		KUNIT_ASSERT_TRUE(test, !(k = delete_at(s, &y[0].h.m.f, now)));
		for (j = 0; j < 3; j++)
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(s->w.al1), free0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		for (j = 0; j < 2; j++)
			streamy_free(&y[j]);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text) + 1);
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= 1);
		KUNIT_EXPECT_GT(test, ops, 300);
		KUNIT_EXPECT_GT(test, again_new, 0);
		printf("        # %s: %u changes, %u of streams, %u big, %u moves, %u commits",
		       v[i].name, ops, puts, big, moves, few);
		printf(", %u files again\n", again_new);
		free(before.text);
		free(after.text);
next:
		ws_free(s);
		free(s);
		free(y);
		refs_dev_put(base);
	}
	free(w);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The name of stream @i of many */
static u16 many_name(u8 *name, u32 i)
{
	char a[8];
	u16 k;

	snprintf(a, sizeof(a), "s%02u", i);
	for (k = 0; a[k]; k++) {
		name[2 * k] = (u8)a[k];
		name[2 * k + 1] = 0;
	}
	return k;
}

/*
 * Many streams in one file (T107, T118): the forms of EXP-912 s5, twelve of 128
 * KiB with 129 leaves below one inner page, and eighty small ones at level 1;
 * then as many as one inner page names, and all go again
 */
static void w1x_stream_many(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f)), *is = calloc(1, sizeof(*is));
	u8 *b = malloc(STREAM_MAX), *got = malloc(STREAM_MAX), name[16];
	struct refs_w1x_own own;
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, j, k;

	KUNIT_ASSERT_TRUE(test, f && is && b && got);
	for (i = 0; i < STREAM_MAX; i++)
		b[i] = (u8)(i * 11 + (i >> 9)) | 1;
	refs_wver_test_old = true;
	nv = wide_vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after;
		struct refs_volume *vol;
		struct arows *a;
		u32 n, made;
		int ret;
		u64 free0;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		if (!is_12(s)) {
			KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
			ws_free(s);
			free(s);
			continue;
		}
		look_at(test, v[i].dev, &before);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		free0 = refs_w1x_free_pages(s->w.al1);
		for (j = 0; j < 2; j++) {
			new_name(f, 0x600, j ? "eighty" : "twelve", 0);
			KUNIT_ASSERT_EQ(test, create_at(s, f, NOW, &nw), 0);
			n = j ? 80 : 12;
			for (k = 0; k < n; k++) {
				u16 u = many_name(name, k);

				do {
					ret = stream_at(s, f, name, u, b + k,
							j ? 100 : STREAM_MAX - k,
							NOW + k);
				} while (again(test, s, ret));
				KUNIT_ASSERT_EQ(test, ret, 0);
			}
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
			row_now(test, vol, 0x600, f, is);
			a = arows_of(test, vol, is);
			KUNIT_EXPECT_EQ(test, a->n, j ? 81 : 397);
			KUNIT_EXPECT_EQ(test, a->says_rows, a->n);
			KUNIT_EXPECT_EQ(test, a->says_pages, a->pages);
			KUNIT_EXPECT_EQ(test, a->level, j ? 1 : 2);
			if (!j) {
				/* one page above the leaves; Windows had 129 */
				KUNIT_EXPECT_EQ(test, a->pages, a->leaves + 1);
				KUNIT_EXPECT_TRUE(test, a->leaves >= 128 &&
						  a->leaves <= 146);
				printf("        # %s: %u leaves\n", v[i].name,
				       a->leaves);
			}
			arows_put(a);
			for (k = 0; k < n; k++) {
				u16 u = many_name(name, k);

				KUNIT_EXPECT_EQ(test, stream_get(test, vol, is, name, u,
								 got),
						j ? 100 : STREAM_MAX - k);
				KUNIT_EXPECT_TRUE(test, !memcmp(got, b + k,
								j ? 100 : STREAM_MAX - k));
			}
			refs_volume_close(vol);
		}
		/* more, until the inner page is full: nothing changes then */
		new_name(f, 0x600, "twelve", 0);
		for (made = 12, ret = 0; !ret; made += !ret) {
			u16 u = many_name(name, made);

			KUNIT_ASSERT_TRUE(test, made < STREAMS - 1);
			do {
				ret = stream_at(s, f, name, u, b, STREAM_MAX, NOW);
			} while (again(test, s, ret));
		}
		KUNIT_EXPECT_EQ(test, ret, -EFBIG);
		untouched_since(test, s);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
		row_now(test, vol, 0x600, f, is);
		a = arows_of(test, vol, is);
		KUNIT_EXPECT_EQ(test, a->says_pages, a->pages);
		KUNIT_EXPECT_EQ(test, a->level, 2);
		/* the clusters of so many pages have pages of their own (FR-052) */
		KUNIT_ASSERT_EQ(test, refs_w1x_own_decode(&own, is->rec + 0x320,
							  is->len - 0x320,
							  vol->vbr.v1x_blocks, false),
				0);
		KUNIT_ASSERT_EQ(test, refs_w1x_own_open(&own, &vol->pc, 0x600, true), 0);
		KUNIT_EXPECT_TRUE(test, own.nleaf);
		printf("        # %s: %u streams of 128 KiB, %u pages in %u clusters, %u leaves\n",
		       v[i].name, made, a->pages, own.n, own.nleaf);
		refs_w1x_own_release(&own);
		arows_put(a);
		refs_volume_close(vol);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		free(after.text);
		/* a stream in the middle goes; then the file, to the last page */
		do {
			ret = unstream_at(s, f, name, many_name(name, 5), NOW);
		} while (again(test, s, ret));
		KUNIT_ASSERT_EQ(test, ret, 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		free(after.text);
		KUNIT_ASSERT_EQ(test, delete_at(s, f, NOW), 0);
		new_name(f, 0x600, "eighty", 0);
		KUNIT_ASSERT_EQ(test, delete_at(s, f, NOW), 0);
		for (k = 0; k < 3; k++)
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(s->w.al1), free0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, entries(after.text), entries(before.text));
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
	}
	free(got);
	free(b);
	free(is);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* What is refused, with nothing changed; sizes around a part */
static void w1x_stream_refused(struct kunit *test)
{
	/* a part of a stream with a name of three units: 0xFE8, 0x3C of them head */
	static const u32 sizes[] = { 0, 1, 0xFE8 - 0x3D, 0xFE8 - 0x3C, 0xFE8 - 0x3B,
				     2 * 0xFE8 - 0x3C, 2 * 0xFE8 - 0x3B };
	static const u32 parts[] = { 1, 1, 1, 1, 2, 2, 3 };
	struct streamy *y = calloc(1, sizeof(*y));
	struct file *f = calloc(1, sizeof(*f)), *is = calloc(1, sizeof(*is));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u8 b[4] = { 1, 2, 3, 4 }, nm[4 * 2];
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, f && y && is);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_volume *vol;
		struct look after;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		refs_wsess_margin_use(&s->w, true);
		name_row(f, 0x600, "alpha.txt", 1);
		memcpy(nm, "i\0n\0f\0o", 8);
		if (!is_12(s)) {
			KUNIT_EXPECT_EQ(test, stream_at(s, f, nm, 4, b, 4, NOW),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, unstream_at(s, f, nm, 4, NOW), -EOPNOTSUPP);
			untouched(test, s);
			KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
			ws_free(s);
			free(s);
			continue;
		}
		KUNIT_EXPECT_EQ(test, unstream_at(s, f, nm, 4, NOW), -ENOENT);
		for (k = 0; k < 4; k++) {
			nm[2] = (u8)"\0:/\\"[k];
			KUNIT_EXPECT_EQ(test, stream_at(s, f, nm, 4, b, 4, NOW), -EINVAL);
		}
		name_row(f, 0x600, "streams.txt", 1);
		/* the name but for case: no fact */
		memcpy(nm, "i\0N\0f\0o", 8);
		KUNIT_EXPECT_EQ(test, stream_at(s, f, nm, 4, b, 4, NOW), -EEXIST);
		KUNIT_EXPECT_EQ(test, unstream_at(s, f, nm, 4, NOW), -ENOENT);
		name_row(f, 0x600, "integrity.bin", 1);
		KUNIT_EXPECT_EQ(test, stream_at(s, f, nm, 4, b, 4, NOW), -EOPNOTSUPP);
		name_row(f, 0x600, "Docs", 2);
		KUNIT_EXPECT_EQ(test, stream_at(s, f, nm, 4, b, 4, NOW), -EOPNOTSUPP);
		name_row(f, 0x600, "none", 1);
		KUNIT_EXPECT_EQ(test, stream_at(s, f, nm, 4, b, 4, NOW), -ENOENT);
		untouched(test, s);

		streamy_new(test, y, "sizes");
		KUNIT_ASSERT_EQ(test, create_at(s, &y->h.m.f, NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, streamy_try(s, y, 1, STREAM_MAX + 1, 1, NOW), -EFBIG);
		untouched_since(test, s);
		for (k = 0; k < ARRAY_SIZE(sizes); k++) {
			struct arows *a;

			KUNIT_ASSERT_EQ(test, streamy_try(s, y, 1, sizes[k], 1, NOW + k),
					0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			streamy_is(test, s->ov, y);
			KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
			row_now(test, vol, 0x600, &y->h.m.f, is);
			a = arows_of(test, vol, is);
			KUNIT_EXPECT_EQ(test, a->n, 1 + parts[k]);
			arows_put(a);
			refs_volume_close(vol);
			/* times and the archive bit as on 3.4 (F-WR-063, F-WR-114) */
			KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + SI_WRITE), NOW + k);
			KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x10), NOW + k);
			KUNIT_EXPECT_EQ(test, refs_le32(is->rec + SI + SI_ATTR), 0x20);
			KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x40), 0);
		}
		KUNIT_ASSERT_EQ(test, streamy_try(s, y, 1, U32_MAX, 1, NOW + 50), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		streamy_is(test, s->ov, y);
		streamy_free(y);
		memset(y, 0, sizeof(*y));
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, "");
		KUNIT_EXPECT_EQ(test, after.c.errors, 0);
		free(after.text);
		ws_free(s);
		free(s);
	}
	free(is);
	free(y);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * Streams written, written again and deleted, cut at every write: a state has
 * the whole stream of one commit or none
 */
static void w1x_stream_cuts(struct kunit *test)
{
	static const struct {
		u32 k;
		u32 len;
	} op[] = {
		{ 1, 100 }, { 2, 3000 }, { 1, 9000 }, { 0, 20000 }, { 5, 0 },
		{ 1, U32_MAX }, { 2, 70 }, { 0, U32_MAX }, { 2, U32_MAX }, { 3, 5 },
		{ 5, STREAM_MAX }, { 1, 200 }, { 5, 50000 }, { 5, U32_MAX },
	};
	static const struct holey_op data[] = {
		{ 0, 0, 3 * CS }, { 2, CS, CS }, { 0, 5 * CS, CS }, { 1, 9 * CS, 0 },
		{ 0, 8 * CS, 7 } };
	struct streamy *y = calloc(1, sizeof(*y));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, k, states = 0;
	u8 *b = malloc(3 * CS);

	KUNIT_ASSERT_TRUE(test, y && b);
	memset(b, 0x5C, 3 * CS);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct snaps l = {};
		struct look first;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &first);
		start(test, s, v[i].dev);
		if ((!v[i].built && entries(first.text) > 20) || !is_12(s)) {
			free(first.text);
			KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
			ws_free(s);
			free(s);
			continue;
		}
		l.text[l.n++] = first.text;
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		streamy_new(test, y, "cut streams");
		KUNIT_ASSERT_EQ(test, create_at(s, &y->h.m.f, NOW, &nw), 0);
		for (k = 0; k < ARRAY_SIZE(op); k++) {
			KUNIT_ASSERT_EQ(test, streamy_try(s, y, op[k].k, op[k].len, (u8)k,
							  NOW + k), 0);
			snap(test, s, &l);
			if (k % 2) {
				KUNIT_ASSERT_EQ(test, holey_try(s, &y->h, &data[k / 2 % 5], b,
								NOW + k), 0);
				holey_do(&y->h, &data[k / 2 % 5], b);
				snap(test, s, &l);
			}
			streamy_is(test, s->ov, y);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		states += cuts_ok(test, s, v[i].dev, &l);
		snaps_put(&l);
		streamy_free(y);
		memset(y, 0, sizeof(*y));
		ws_free(s);
		free(s);
	}
	printf("        # %u states\n", states);
	free(b);
	free(y);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * A file whose cluster the allocator calls free keeps its size: to free it
 * again, or to give the cluster to another file, would spread the damage
 */
static void w1x_data_damage(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	name_row(f, 0x600, "alpha.txt", 1);
	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_w1x_arow *r;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		/* alpha.txt lies in cluster 0x80 */
		r = &s->w.al1->tab[REFS_W1X_0D].rows[0];
		KUNIT_ASSERT_TRUE(test, r->bm[0x10] & 1);
		r->bm[0x10] &= ~1;
		KUNIT_EXPECT_EQ(test, size_at(s, f, 0, NOW), -EROFS);
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), -EROFS);
		KUNIT_EXPECT_EQ(test, s->w.al1->nlog, 0);
		untouched(test, s);
		r->bm[0x10] |= 1;
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * A volume filled to what file data may have (FR-023): a size that does not
 * fit is refused with nothing changed, the last cluster is given, tables go
 * on, and truncates give all of it back after a commit
 */
static void w1x_data_full(struct kunit *test)
{
	struct file *f = calloc(FILL_FILES, sizeof(*f));
	struct vol v[MAX_VOLS];
	struct refs_wns_new nw;
	u32 nv, i, k;
	u8 b = 3;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after;
		u64 room, all = 0, n;
		u32 files = 0, last = 1;
		char name[32];
		int ret;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		if (v[i].built) {
			/* no byte for data: 64 MiB are less than Windows keeps */
			new_name(f, 0x600, "alpha.txt", 0);
			KUNIT_EXPECT_EQ(test, size_at(s, f, 8 * CS, NOW), -ENOSPC);
			untouched(test, s);
			refs_wsess_margin_use(&s->w, true);
		}
		for (;;) {
			KUNIT_ASSERT_TRUE(test, files < FILL_FILES);
			snprintf(name, sizeof(name), "fill %03u", files);
			new_name(&f[files], 0x600, name, 0);
			ret = create_at(s, &f[files], NOW, &nw);
			/* with the reserve open the last clusters are for pages */
			if (ret == -ENOSPC && v[i].built && files) {
				untouched_since(test, s);
				last = 0;
				break;
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			room = refs_w1x_free_data(s->w.al1);
			KUNIT_EXPECT_EQ(test, size_at(s, &f[files], room * CS + 1,
						      NOW), -ENOSPC);
			untouched_since(test, s);
			KUNIT_EXPECT_EQ(test, write_at(s, &f[files], room * CS, &b,
						       1, NOW), -ENOSPC);
			untouched_since(test, s);
			if (!files)
				all = room;
			if (!room)
				break;
			/*
			 * the clear clusters are in many places, more than one
			 * leaf has rows for on a fragmented volume (OQ-32); with
			 * the reserve open the pages need some of them
			 */
			for (n = room; n; n = ret == -EFBIG ? n / 2 : n - 1) {
				ret = size_at(s, &f[files], n * CS, NOW);
				if (ret != -EFBIG && (ret != -ENOSPC || !v[i].built))
					break;
				untouched_since(test, s);
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			/* and a cluster or two for the folder's pages */
			KUNIT_EXPECT_TRUE(test, refs_w1x_free_data(s->w.al1) <= room - n);
			KUNIT_EXPECT_TRUE(test, refs_w1x_free_data(s->w.al1) + n + 3 >=
					  room);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			files++;
		}
		for (k = 0; k < files; k++)
			KUNIT_ASSERT_EQ(test, k % 2 ? delete_at(s, &f[k], NOW + 1) :
					size_at(s, &f[k], 0, NOW + 1), 0);
		/* held until the commit is on the medium */
		KUNIT_EXPECT_TRUE(test, refs_w1x_free_data(s->w.al1) <
				  (last ? 1 : REFS_W1X_NAME_ROOM));
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_TRUE(test, refs_w1x_free_data(s->w.al1) + files >= all);
		KUNIT_ASSERT_EQ(test, write_at(s, &f[0], 3 * CS, &b, 1, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, entries(after.text),
				entries(before.text) + files - files / 2 + last);
		/* the root's times */
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= 1);
		printf("        # %s: room for %llu clusters, %u files\n",
		       v[i].name, (unsigned long long)all, files);
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* One operation as the drivers run it, with their question for space */
static int op_at(struct ws *s, enum ws_kind kind, const char *path, u64 a, u64 b)
{
	const struct ws_op op = {
		.kind = kind, .path = path, .a = a, .b = b, .seed = "1", .via = -1 };

	return ws_do(s, &op);
}

/*
 * Files of @f, from @from on, take clusters until @left are clear, with what
 * Windows holds back; returns the number of files
 */
static u32 fill_to(struct kunit *test, struct ws *s, struct file *f, u32 from,
		   u64 left)
{
	struct refs_wns_new nw;
	char name[32];
	u32 k = from;
	u64 n;
	int ret;

	while (k < FILL_FILES) {
		s->w.al1->keep = 0;
		snprintf(name, sizeof(name), "fill %03u", k);
		new_name(&f[k], 0x600, name, 0);
		ret = create_at(s, &f[k], NOW, &nw);
		if (!ret)
			ret = ws_commit(s);
		KUNIT_ASSERT_EQ(test, ret, 0);
		k++;
		if (refs_w1x_free_pages(s->w.al1) <= left)
			return k;
		for (n = refs_w1x_free_pages(s->w.al1) - left; n; n /= 2) {
			s->w.al1->keep = 0;
			ret = size_at(s, &f[k - 1], n * CS, NOW);
			if (ret != -EFBIG)
				break;
		}
		if (!ret)
			ret = ws_commit(s);
		KUNIT_ASSERT_EQ(test, ret, 0);
		if (refs_w1x_free_pages(s->w.al1) <= left)
			return k;
	}
	KUNIT_EXPECT_TRUE(test, refs_w1x_free_pages(s->w.al1) <= left);
	return k;
}

#define WIDE		3	/* ranges of 64 MiB of a built volume */
#define RANGE_BLOCKS	4096

/* The builder's volumes with ranges that have no row yet, and the images */
static u32 wide_of(struct kunit *test, struct vol *v, u32 nbuilt)
{
	u32 nv = vols_of(test, v, nbuilt), i;
	u64 bytes;
	u8 *img;

	for (i = 0; i < nv && v[i].built; i++) {
		img = rb_v1x_volume_of(1 + i % 2, i < 2 ? RB_V1X_OK : RB_V1X_JOURNAL,
				       WIDE, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		refs_dev_put(v[i].dev);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &v[i].dev), 0);
		refs_free(img);
	}
	return nv;
}

static u32 wide_vols(struct kunit *test, struct vol *v)
{
	return wide_of(test, v, 2);
}

/* The same with the built ones that have a change journal */
static u32 wide_vols_j(struct kunit *test, struct vol *v)
{
	return wide_of(test, v, 4);
}

struct ranges {
	u32 rows;	/* of table 0x0D */
	u32 empty;	/* of them without a set bit */
	u32 own;	/* with the word 0xFFFD at +0x28 */
	u32 pages;	/* of the three tables */
	u64 clear;	/* clusters clear in them */
	u64 low;	/* the same, below the first range without a row */
	u32 run;	/* the most of them in one piece */
	u64 none;	/* clusters of ranges without a row */
};

/* What the allocator tables of @dev say, table 0x0E as F-V1X-044 has it */
static void ranges_say(struct kunit *test, struct refs_dev *dev, struct ranges *g)
{
	struct refs_w1x_alloc *a = calloc(1, sizeof(*a));
	const struct refs_w1x_atab *d, *e;
	struct refs_volume *vol;
	u32 i, k = 0, len;
	u64 at;

	KUNIT_ASSERT_NOT_NULL(test, a);
	memset(g, 0, sizeof(*g));
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(a, vol), 0);
	d = &a->tab[REFS_W1X_0D];
	e = &a->tab[REFS_W1X_0E];
	g->rows = d->n;
	g->pages = a->pages;
	for (at = 0; at < a->nblocks; at += RANGE_BLOCKS) {
		const struct refs_w1x_arow *up = &e->rows[at / 0x100000];
		bool row = k < d->n && d->rows[k].start == at;

		i = (u32)(at % 0x100000 / RANGE_BLOCKS);
		KUNIT_EXPECT_EQ(test, up->start, at / 0x100000 * 0x100000);
		KUNIT_EXPECT_EQ(test, up->bm[i / 8] >> (i % 8) & 1, row);
		if (!row) {
			g->none += RANGE_BLOCKS / 4;
			continue;
		}
		g->clear += d->rows[k].clear;
		for (i = 0, len = 0; !g->none && i < RANGE_BLOCKS / 4; i++) {
			bool set = d->rows[k].bm[i / 8] >> (i % 8) & 1;

			len = set ? 0 : len + 1;
			g->low += !set;
			g->run = len > g->run ? len : g->run;
		}
		g->empty += d->rows[k].clear == RANGE_BLOCKS / 4;
		g->own += d->rows[k].w28 == 0xFFFD;
		k++;
	}
	KUNIT_EXPECT_EQ(test, k, d->n);
	refs_w1x_alloc_release(a);
	refs_volume_close(vol);
	free(a);
}

/*
 * Ranges of 64 MiB (FR-022): the first cluster of one adds its row and sets
 * its bit in the commit that uses it, cut at every write; a range that is
 * empty again keeps both, and the free space is what it was (FR-023)
 */
static void w1x_ranges(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, states = 0;

	refs_wver_test_old = true;
	nv = wide_vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(3, sizeof(*s)), *c = s + 1, *e = s + 2;
		struct ranges was, is, last;
		struct refs_wns_new nw;
		struct snaps l = {};
		struct look base;
		struct file f;
		u32 now, held;
		u64 free0, n;
		u8 b = 9;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &base);
		ranges_say(test, v[i].dev, &was);
		n = entries(base.text);
		free(base.text);
		start(test, s, v[i].dev);
		free0 = refs_w1x_free_pages(s->w.al1);
		KUNIT_EXPECT_EQ(test, free0, was.clear + was.none);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_data(s->w.al1) + s->w.al1->keep,
				free0 > s->w.al1->keep ? free0 : s->w.al1->keep);
		if (v[i].built)
			refs_wsess_margin_use(&s->w, true);
		if (!was.none || (!v[i].built && n > 20) ||
		    was.low + 100 > refs_w1x_free_data(s->w.al1) ||
		    was.low > 2048) {
			ws_finish(s);
			goto next;
		}
		new_name(&f, 0x600, "range", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, &f, NOW, &nw), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		/* all but a few clusters below the first range without a row */
		new_name(&f, 0x600, "other", 0);
		KUNIT_ASSERT_EQ(test, create_at(s, &f, NOW, &nw), 0);
		for (n = 0; ; n += is.run) {
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			ranges_say(test, s->ov, &is);
			if (is.run > is.low - 9)
				is.run = (u32)is.low - 9;
			if (is.low < 30)
				break;
			KUNIT_ASSERT_EQ(test, size_at(s, &f, (n + is.run) * CS,
						      NOW), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		KUNIT_EXPECT_EQ(test, is.rows, was.rows);
		look_at(test, s->ov, &base);
		KUNIT_EXPECT_STREQ(test, base.c.first, "");
		l.text[l.n++] = base.text;
		if (v[i].built) {
			/* no block in the runs for a row: the last range has one */
			start(test, c, s->ov);
			refs_wsess_margin_use(&c->w, true);
			for (refs_w1x_run_room(c->w.al1, &now, &held);
			     now > c->w.al1->pages + 1; now--)
				KUNIT_ASSERT_EQ(test, refs_w1x_run_take(c->w.al1, &n),
						0);
			new_name(&f, 0x600, "range", 0);
			KUNIT_ASSERT_EQ(test, size_at(c, &f, 500 * CS, NOW), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(c), 0);
			KUNIT_EXPECT_EQ(test, size_at(c, &f, 1500 * CS, NOW),
					-ENOSPC);
			untouched_since(test, c);
			new_name(&f, 0x600, "with pages", 0);
			KUNIT_ASSERT_EQ(test, create_at(c, &f, NOW, &nw), 0);
			KUNIT_ASSERT_EQ(test, ws_finish(c), 0);
			ranges_say(test, c->ov, &is);
			KUNIT_EXPECT_EQ(test, is.rows, was.rows);
			ws_free(c);
		}

		start(test, c, s->ov);
		if (v[i].built)
			refs_wsess_margin_use(&c->w, true);
		new_name(&f, 0x600, "range", 0);
		KUNIT_ASSERT_EQ(test, write_at(c, &f, 40 * CS, &b, 1, NOW), 0);
		snap(test, c, &l);
		ranges_say(test, c->ov, &is);
		KUNIT_EXPECT_EQ(test, is.rows, was.rows + 1);
		KUNIT_EXPECT_EQ(test, is.own, was.own + 1);
		KUNIT_EXPECT_EQ(test, is.none + RANGE_BLOCKS / 4, was.none);
		KUNIT_ASSERT_EQ(test, ws_finish(c), 0);
		states += cuts_ok(test, c, s->ov, &l);
		start(test, e, c->ov);
		/* empty again */
		free0 = refs_w1x_free_pages(e->w.al1) + 41;
		KUNIT_ASSERT_EQ(test, delete_at(e, &f, NOW + 1), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(e), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(e), 0);
		ranges_say(test, e->ov, &last);
		KUNIT_EXPECT_EQ(test, last.rows, is.rows);
		KUNIT_EXPECT_EQ(test, last.empty, was.empty + 1);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(e->w.al1), free0);
		KUNIT_EXPECT_EQ(test, free0, last.clear + last.none);
		/* and used again: a row that is there */
		KUNIT_ASSERT_EQ(test, create_at(e, &f, NOW, &nw), 0);
		if (v[i].built)
			refs_wsess_margin_use(&e->w, true);
		KUNIT_ASSERT_EQ(test, write_at(e, &f, 40 * CS, &b, 1, NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(e), 0);
		ranges_say(test, e->ov, &is);
		KUNIT_EXPECT_EQ(test, is.rows, last.rows);
		KUNIT_EXPECT_EQ(test, is.empty, was.empty);
		look_at(test, e->ov, &base);
		KUNIT_EXPECT_STREQ(test, base.c.first, "");
		KUNIT_EXPECT_EQ(test, base.c.errors, 0);
		free(base.text);
		snaps_put(&l);
		printf("        # %s: %u rows, then %u, %u of them empty\n",
		       v[i].name, was.rows, last.rows, last.empty);
		ws_free(e);
		ws_free(c);
next:
		ws_free(s);
		free(s);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

#define BIG_FILES	7
#define BIG_SIZE	(300ULL * 1024 * CS)	/* an extent in each range */

/* @cut: a torn or older checkpoint is worth a warning */
static void strict_at(struct kunit *test, struct refs_dev *dev, bool cut)
{
	struct refs_strict_report r = {};
	struct refs_volume *vol;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	KUNIT_EXPECT_STREQ(test, r.n && (!cut || r.errors) ? r.f[0].text : "", "");
	KUNIT_EXPECT_EQ(test, r.errors, 0);
	KUNIT_EXPECT_TRUE(test, cut || !r.warnings);
	refs_strict_free(&r);
	refs_volume_close(vol);
}

/*
 * Images over 16 GiB (T126): table 0x0E has several rows, table 0x0D up to
 * 41 pages, rows without a set bit and leaves without a row (F-V1X-044,
 * F-V1X-059). Files over 300 ranges each come and go; the contents are not
 * read back, they are only size. The first and the last commit are cut at
 * every write
 */
static void w1x_large(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k, states = 0;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(3, sizeof(*s));
		struct file *f = calloc(BIG_FILES, sizeof(*f));
		struct ranges was, is;
		struct refs_wns_new nw;
		u32 n, h, pass;
		u64 free0, size = BIG_SIZE;

		KUNIT_ASSERT_TRUE(test, s && f);
		start(test, s, v[i].dev);
		if (s->w.al1->nblocks <= 0x100000) {
			ws_finish(s);
			goto next;
		}
		strict_at(test, v[i].dev, false);
		ranges_say(test, v[i].dev, &was);
		free0 = refs_w1x_free_pages(s->w.al1);
		KUNIT_EXPECT_EQ(test, free0, was.clear + was.none);
		is = was;
		/* over 256 GiB: most of the volume, table 0x0D over more pages */
		if (s->w.al1->nblocks > 0x1000000)
			size = s->w.al1->nblocks / RANGE_BLOCKS / BIG_FILES *
			       RANGE_BLOCKS * BS;
		/* a full one: pieces of its last ranges */
		if (refs_w1x_free_data(s->w.al1) * CS < 2 * size)
			size /= 6;
		for (n = 0; n < BIG_FILES; n++) {
			char name[16];

			if (refs_w1x_free_data(s->w.al1) * CS < size + 9 * CS)
				break;
			snprintf(name, sizeof(name), "big %u", n);
			new_name(&f[n], 0x600, name, 0);
			KUNIT_ASSERT_EQ(test, create_at(s, &f[n], NOW, &nw), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			/* the free clusters can be in too many pieces */
			if (size_at(s, &f[n], size, NOW) == -EFBIG) {
				untouched_since(test, s);
				KUNIT_ASSERT_EQ(test, delete_at(s, &f[n], NOW), 0);
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				break;
			}
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			strict_at(test, s->ov, false);
			ranges_say(test, s->ov, &is);
		}
		printf("        # %s: %u rows, %u empty, %u pages; with %u files %u, %u, %u\n",
		       v[i].name, was.rows, was.empty, was.pages, n, is.rows,
		       is.empty, is.pages);
		for (k = 0; k < n; k++) {
			/* the odd ones first */
			h = k < n / 2 ? 2 * k + 1 : 2 * (k - n / 2);
			KUNIT_ASSERT_EQ(test, delete_at(s, &f[h], NOW), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			strict_at(test, s->ov, false);
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		ranges_say(test, s->ov, &is);
		KUNIT_EXPECT_TRUE(test, is.clear + is.none + 2 >= free0 &&
				  is.clear + is.none <= free0);
		/* one of the files, each of its two commits cut */
		for (pass = 0; n && pass < 2; pass++) {
			struct refs_dev *base = pass ? s[1].ov : v[i].dev;
			struct ws *x = &s[1 + pass];

			start(test, x, base);
			if (!pass) {
				KUNIT_ASSERT_EQ(test, create_at(x, &f[0], NOW, &nw), 0);
				KUNIT_ASSERT_EQ(test, size_at(x, &f[0], size, NOW),
						0);
			} else {
				KUNIT_ASSERT_EQ(test, delete_at(x, &f[0], NOW), 0);
			}
			KUNIT_ASSERT_EQ(test, ws_finish(x), 0);
			for (k = 0; k <= refs_wdev_nevents(x->rec); k++)
				for (h = 0; h < 4; h++) {
					struct refs_dev *cut;

					KUNIT_ASSERT_EQ(test, ws_cut(x->rec, base, k,
								     k + 1, h < 2 ? h :
								     WS_LOSS_TEAR,
								     h == 2 ? 512 : 4096,
								     &cut), 0);
					strict_at(test, cut, true);
					refs_dev_put(cut);
					states++;
				}
		}
		ws_free(&s[2]);
		ws_free(&s[1]);
next:
		ws_free(s);
		free(s);
		free(f);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * FR-023 as the drivers ask: at the limit of Windows everything goes on that
 * needs no new data cluster, names as long as 64 clusters are clear
 */
static void w1x_space(struct kunit *test)
{
	const struct refs_wsess_ask over = {
		.data = 3, .waits = 2, .file = true, .has = CS + 1, .end = 2 * CS };
	const struct refs_wsess_ask grow = {
		.data = 1, .file = true, .has = CS, .end = CS + 1 };
	const struct refs_wsess_ask name = { .data = 2, .waits = 2 };
	struct file *f = calloc(FILL_FILES, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, n;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after;
		u64 keep, left;

		KUNIT_ASSERT_NOT_NULL(test, s);
		look_at(test, v[i].dev, &before);
		start(test, s, v[i].dev);
		s->content = ws_lab_bytes;
		keep = s->w.al1->keep;
		KUNIT_ASSERT_EQ(test, op_at(s, WS_CREATE, "/at limit.bin", 0, 0), 0);
		s->w.al1->keep = 0;
		KUNIT_ASSERT_EQ(test, op_at(s, WS_WRITE, "/at limit.bin", 0,
					    3 * CS - 5), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, s->w.al1->keep, keep);
		n = fill_to(test, s, f, 0, keep);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_data(s->w.al1), 0ULL);
		/* the kernel: dirty data waits, but an overwrite takes nothing */
		KUNIT_EXPECT_TRUE(test, refs_wsess_room(&s->w, &over));
		KUNIT_EXPECT_FALSE(test, refs_wsess_room(&s->w, &grow));
		KUNIT_EXPECT_FALSE(test, refs_wsess_room(&s->w, &name));

		/* no new cluster */
		KUNIT_EXPECT_EQ(test, op_at(s, WS_WRITE, "/at limit.bin", 5,
					    2 * CS), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_APPEND, "/at limit.bin", 5, 0), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_ATTRIB, "/at limit.bin", 0x22, 0), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_SETTIME, "/at limit.bin",
					    1000000000ULL, 1000000000ULL), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_CREATE, "/a name.bin", 0, 0), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		/* folders and moves take pages only */
		KUNIT_EXPECT_EQ(test, op_at(s, WS_MKDIR, "/at dir", 0, 0), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_MKDIR, "/at dir 2", 0, 0), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_CREATE, "/at dir/a", 0, 0), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, core_move(test, s, "/at dir/a", "/at dir 2/b",
						NOW), 0);
		KUNIT_EXPECT_EQ(test, core_move(test, s, "/at limit.bin", "/at dir 2/c",
						NOW), 0);
		KUNIT_EXPECT_EQ(test, core_move(test, s, "/at dir 2/c", "/at limit.bin",
						NOW), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_RMDIR, "/at dir", 0, 0), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		/* one more */
		KUNIT_EXPECT_EQ(test, op_at(s, WS_APPEND, "/at limit.bin", 1, 0),
				-ENOSPC);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_TRUNC, "/at limit.bin",
					    3 * CS + 1, 0), -ENOSPC);
		untouched_since(test, s);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_TRUNC, "/at limit.bin", CS, 0), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);

		/* below 64 clear ones: no new name, all the others go on */
		n = fill_to(test, s, f, n, REFS_W1X_NAME_ROOM - 1);
		left = refs_w1x_free_pages(s->w.al1);
		KUNIT_EXPECT_TRUE(test, left > REFS_W1X_NAME_ROOM - 4);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_CREATE, "/b name.bin", 0, 0),
				-ENOSPC);
		new_name(&f[n], 0x600, "b name.bin", 0);
		{
			struct refs_wns_new nw;

			KUNIT_EXPECT_EQ(test, create_at(s, &f[n], NOW, &nw), -ENOSPC);
		}
		KUNIT_EXPECT_EQ(test, op_at(s, WS_MKDIR, "/c dir", 0, 0), -ENOSPC);
		untouched_since(test, s);
		KUNIT_EXPECT_EQ(test, core_move(test, s, "/at dir 2/b", "/moved.bin",
						NOW), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, core_move(test, s, "/a name.bin", "/moved.bin",
						NOW), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_RMDIR, "/at dir 2", 0, 0), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_WRITE, "/at limit.bin", 5, 100), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_ATTRIB, "/at limit.bin", 0x20, 0), 0);
		for (k = 0; k < n; k++)
			KUNIT_EXPECT_EQ(test, size_at(s, &f[k], 0, NOW + 1), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, op_at(s, WS_CREATE, "/b name.bin", 0, 0), 0);

		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, entries(after.text),
				entries(before.text) + n + 3);
		KUNIT_EXPECT_TRUE(test, entries_gone(before.text, after.text) <= 1);
		printf("        # %s: %u files, %llu clusters left\n", v[i].name, n,
		       (unsigned long long)left);
		free(before.text);
		free(after.text);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- names that go, change and move (T059 to T065, T119 to T123) ---- */

/*
 * The whole tree as the tests expect it. What only the volume knows (the
 * number of a new file, the hash of what was written) is taken over at the
 * first comparison and may not change after it.
 */
struct ent {
	char *path;		/* without the first '/' */
	bool dir;
	bool fresh;		/* id and hash not known yet */
	bool data;		/* hash not known yet */
	struct refs_file_id id;
	u64 t[4];		/* creation, write, change, access */
	u32 attr;
	u32 tag;
	u64 size;
	u64 hash;
};

struct tree {
	struct ent *e;
	u32 n;
	u32 cap;
	u32 bad;		/* what could not be read */
};

static struct ent *tree_add(struct tree *t, const char *path)
{
	if (t->n == t->cap) {
		t->cap = t->cap ? 2 * t->cap : 64;
		t->e = realloc(t->e, t->cap * sizeof(*t->e));
		if (!t->e)
			abort();
	}
	memset(&t->e[t->n], 0, sizeof(*t->e));
	t->e[t->n].path = strdup(path);
	return &t->e[t->n++];
}

static void tree_put(struct tree *t)
{
	while (t->n)
		free(t->e[--t->n].path);
	free(t->e);
	memset(t, 0, sizeof(*t));
}

struct scan {
	struct refs_ns *ns;
	struct tree *t;
	const char *path;
	u64 *ids;		/* folders to go into, with their paths */
	char **paths;
	u32 n;
};

static u64 hash_of(struct refs_ns *ns, const struct refs_entry *e, int *err)
{
	static u8 b[1 << 16];
	struct refs_stream *st;
	u64 h = 0xcbf29ce484222325ULL, off = 0;
	u32 got, i;

	*err = refs_stream_open(ns, e, REFS_S_DATA, NULL, 0, &st);
	if (*err)
		return 0;
	while (off < e->rec.size) {
		u64 want = e->rec.size - off;

		*err = refs_stream_read(st, off, b,
					want < sizeof(b) ? (u32)want : sizeof(b), &got);
		if (*err || !got)
			break;
		for (i = 0; i < got; i++)
			h = (h ^ b[i]) * 0x100000001b3ULL;
		off += got;
	}
	refs_stream_close(st);
	return h;
}

static int scan_cb(void *ctx, const struct refs_entry *e)
{
	struct scan *c = ctx;
	char name[1024], path[4096];
	struct ent *x;
	int err = 0;

	refs_utf16_to_display(e->name, e->name_len, name, sizeof(name));
	snprintf(path, sizeof(path), "%s%s%s", c->path, c->path[0] ? "/" : "", name);
	if (e->rec_err) {
		c->t->bad++;
		return 0;
	}
	x = tree_add(c->t, path);
	x->dir = e->is_dir;
	refs_entry_id(e, &x->id);
	x->t[0] = e->rec.t.creation;
	x->t[1] = e->rec.t.write;
	x->t[2] = e->rec.t.change;
	x->t[3] = e->rec.t.access;
	x->attr = e->rec.attributes;
	x->tag = e->rec.reparse_tag;
	x->size = e->is_dir ? 0 : e->rec.size;
	if (!e->is_dir && !x->tag)
		x->hash = hash_of(c->ns, e, &err);
	c->t->bad += !!err;
	if (e->is_dir && !x->tag) {
		c->ids = realloc(c->ids, (c->n + 1) * sizeof(*c->ids));
		c->paths = realloc(c->paths, (c->n + 1) * sizeof(*c->paths));
		c->ids[c->n] = e->dir_id;
		c->paths[c->n++] = strdup(path);
	}
	return 0;
}

static void scan_dir(struct refs_ns *ns, struct tree *t, const char *path, u64 id)
{
	struct scan c = { .ns = ns, .t = t, .path = path };

	if (refs_ns_list(ns, id, REFS_NS_INFO, scan_cb, &c))
		t->bad++;
	while (c.n) {
		c.n--;
		scan_dir(ns, t, c.paths[c.n], c.ids[c.n]);
		free(c.paths[c.n]);
	}
	free(c.ids);
	free(c.paths);
}

static int ent_cmp(const void *a, const void *b)
{
	return strcmp(((const struct ent *)a)->path, ((const struct ent *)b)->path);
}

/* Everything on @dev */
static void scan(struct kunit *test, struct refs_dev *dev, struct tree *t)
{
	struct refs_volume *vol;
	struct refs_dev *view;
	struct refs_ns *ns;

	memset(t, 0, sizeof(*t));
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	scan_dir(ns, t, "", 0x600);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(view);
	if (t->n)
		qsort(t->e, t->n, sizeof(*t->e), ent_cmp);
}

static bool same_ent(struct ent *want, const struct ent *is)
{
	if (want->fresh) {
		want->id = is->id;
		want->hash = is->hash;
		want->fresh = false;
	}
	if (want->data) {
		want->hash = is->hash;
		want->data = false;
	}
	return !strcmp(want->path, is->path) && want->dir == is->dir &&
	       want->id.dir == is->id.dir && want->id.number == is->id.number &&
	       !is->id.moved && !memcmp(want->t, is->t, sizeof(is->t)) &&
	       want->attr == is->attr && want->tag == is->tag &&
	       want->size == is->size && want->hash == is->hash;
}

/* @dev holds @want and nothing else, and the strict checker is as before */
static void tree_is(struct kunit *test, struct refs_dev *dev, struct tree *want,
		    const struct ws_check *was)
{
	struct refs_dev *view;
	struct ws_check c = {};
	struct tree is;
	u32 i, k, diff = 0, twice = 0;

	scan(test, dev, &is);
	if (want->n)
		qsort(want->e, want->n, sizeof(*want->e), ent_cmp);
	KUNIT_EXPECT_EQ(test, is.n, want->n);
	KUNIT_EXPECT_EQ(test, is.bad, want->bad);
	for (i = 0; i < is.n && i < want->n; i++) {
		struct ent *w = &want->e[i], *x = &is.e[i];

		if (same_ent(w, x))
			continue;
		if (!diff++)
			printf("        # want %s id %llx/%llu t %llx %llx %llx attr %x size %llu\n"
			       "        # is   %s id %llx/%llu t %llx %llx %llx attr %x size %llu\n",
			       w->path, (unsigned long long)w->id.dir,
			       (unsigned long long)w->id.number,
			       (unsigned long long)w->t[1], (unsigned long long)w->t[2],
			       (unsigned long long)w->t[3], w->attr,
			       (unsigned long long)w->size, x->path,
			       (unsigned long long)x->id.dir,
			       (unsigned long long)x->id.number,
			       (unsigned long long)x->t[1], (unsigned long long)x->t[2],
			       (unsigned long long)x->t[3], x->attr,
			       (unsigned long long)x->size);
	}
	KUNIT_EXPECT_EQ(test, diff, 0);
	/* a file ID is one file's; on the big folders of Windows by sample */
	for (i = 0; i < is.n; i += is.n > 2000 ? 97 : 1)
		for (k = 0; k < is.n; k++)
			twice += k != i && is.e[k].id.dir == is.e[i].id.dir &&
				 is.e[k].id.number == is.e[i].id.number;
	KUNIT_EXPECT_EQ(test, twice, 0);
	tree_put(&is);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	ws_check_dev(view, NULL, true, &c);
	refs_dev_put(view);
	KUNIT_ASSERT_TRUE(test, c.strict_run);
	KUNIT_EXPECT_STREQ(test, c.first, was->first);
	KUNIT_EXPECT_EQ(test, c.errors, was->errors);
	KUNIT_EXPECT_EQ(test, c.warnings, was->warnings);
	KUNIT_EXPECT_EQ(test, c.leaks, was->leaks);
}

static struct ent *tree_find(struct tree *t, const char *path)
{
	u32 i;

	for (i = 0; i < t->n; i++)
		if (!strcasecmp(t->e[i].path, path + (*path == '/')))
			return &t->e[i];
	return NULL;
}

/* The folder of @path changed at @now; the root has no entry */
static void tree_touch(struct tree *t, const char *path, u64 now)
{
	char *up = strdup(path), *end = strrchr(up, '/');
	struct ent *d;

	if (end && end != up) {
		*end = 0;
		d = tree_find(t, up);
		if (d) {
			d->t[1] = now;
			d->t[2] = now;
			d->t[3] = now;
		}
	}
	free(up);
}

static void tree_del(struct tree *t, const char *path, u64 now)
{
	struct ent *x = tree_find(t, path);

	tree_touch(t, path, now);
	free(x->path);
	*x = t->e[--t->n];
}

/* @path becomes @dst, with everything below it */
static void tree_move(struct tree *t, const char *path, const char *dst, u64 now)
{
	size_t len = strlen(path) - 1;
	struct ent *x = tree_find(t, dst);
	bool dir;
	u32 i;

	/* a folder keeps its own times, a file gets a new change time */
	if (x && strcasecmp(path, dst))
		tree_del(t, dst, now);
	x = tree_find(t, path);
	dir = x->dir;
	if (!dir)
		x->t[2] = now;
	for (i = 0; i < t->n; i++) {
		char *was = t->e[i].path, *to;

		if (strncasecmp(was, path + 1, len) || (was[len] && was[len] != '/'))
			continue;
		if (was[len] && !dir)
			continue;
		to = malloc(strlen(was) + strlen(dst) + 1);
		sprintf(to, "%s%s", dst + 1, was + len);
		free(was);
		t->e[i].path = to;
	}
	tree_touch(t, path, now);
	tree_touch(t, dst, now);
}

/* A run of operations on a volume and on its model */
struct run {
	struct ws *s;
	struct tree t;
	struct ws_check was;
	u64 now;
	u32 ops;
	bool small;
};

static void run_start(struct kunit *test, struct run *r, struct refs_dev *dev)
{
	struct refs_dev *view;

	memset(r, 0, sizeof(*r));
	r->s = calloc(1, sizeof(*r->s));
	KUNIT_ASSERT_NOT_NULL(test, r->s);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	ws_check_dev(view, NULL, true, &r->was);
	refs_dev_put(view);
	scan(test, dev, &r->t);
	start(test, r->s, dev);
	r->s->content = ws_lab_bytes;
	r->small = !refs_w1x_free_data(r->s->w.al1);
	r->now = NOW;
}

static void run_stop(struct kunit *test, struct run *r)
{
	KUNIT_ASSERT_EQ(test, ws_finish(r->s), 0);
	tree_is(test, r->s->ov, &r->t, &r->was);
	tree_put(&r->t);
	ws_free(r->s);
	free(r->s);
}

static void run_commit(struct kunit *test, struct run *r)
{
	KUNIT_ASSERT_EQ(test, ws_commit(r->s), 0);
	tree_is(test, r->s->ov, &r->t, &r->was);
}

/* The object ID of folder @path ("" the root) of the open transaction */
static u64 dir_of(struct kunit *test, struct ws *s, const char *path)
{
	u8 n16[512], stored[512];
	char one[256];
	struct refs_wns_ctx c;
	struct refs_entry e;
	bool changed;
	u64 dir = 0x600;
	u16 u;

	while (*path == '/')
		path++;
	while (*path) {
		size_t l = strcspn(path, "/");

		snprintf(one, sizeof(one), "%.*s", (int)l, path);
		for (u = 0; one[u]; u++)
			refs_put_le16(n16 + 2 * u, (u8)one[u]);
		refs_wsess_ctx(&s->w, &c);
		KUNIT_ASSERT_EQ(test, refs_wns_lookup(s->w.tx, &c, dir, n16, u, &e,
						      stored, &changed), 0);
		KUNIT_ASSERT_TRUE(test, e.is_dir);
		dir = e.dir_id;
		path += l + (path[l] == '/');
	}
	return dir;
}

/* rename or move by the core, as refs-fuse calls it: another case too */
static int core_move(struct kunit *test, struct ws *s, const char *path,
		     const char *dst, u64 now)
{
	struct file *f = calloc(1, sizeof(*f)), *t = calloc(1, sizeof(*t));
	const char *pn = strrchr(path, '/'), *dn = strrchr(dst, '/');
	char up[700];
	struct refs_wns_ctx c;
	int ret;

	KUNIT_ASSERT_TRUE(test, f && t);
	snprintf(up, sizeof(up), "%.*s", (int)(pn - path), path);
	name_row(f, dir_of(test, s, up), pn + 1, 1);
	snprintf(up, sizeof(up), "%.*s", (int)(dn - dst), dst);
	name_row(t, dir_of(test, s, up), dn + 1, 1);
	do {
		refs_wsess_ctx(&s->w, &c);
		refs_wsess_margin_use(&s->w, true);
		ret = f->dir == t->dir ?
		      refs_wns_rename(s->w.tx, &c, f->dir, NAME(f), UNITS(f),
				      NAME(t), UNITS(t), now) :
		      refs_wns_move(s->w.tx, &c, f->dir, NAME(f), UNITS(f), t->dir,
				    NAME(t), UNITS(t), now);
		refs_wsess_margin_use(&s->w, false);
	} while (ret == -EAGAIN && !ws_commit(s));
	free(f);
	free(t);
	return refs_wsess_done(&s->w, ret, 0);
}

static int run_op(struct run *r, enum ws_kind kind, const char *path,
		  const char *dst, u64 a, u64 b)
{
	const struct ws_op op = { .kind = kind, .path = path, .dst = dst, .a = a,
				  .b = b, .seed = "1", .via = -1 };
	int ret;

	r->ops++;
	/* the built volumes are smaller than what Windows holds back */
	if (r->small)
		r->s->w.al1->keep = 0;
	ret = ws_do(r->s, &op);
	r->now = r->s->now;	/* its own clock */
	return ret;
}

/* What the folder of @path hands down: integrity */
static u32 tree_down(struct tree *t, const char *path)
{
	const char *end = strrchr(path, '/');
	struct ent *d = NULL;
	char up[700];

	snprintf(up, sizeof(up), "%.*s", (int)(end - path), path);
	if (up[0])
		d = tree_find(t, up);
	return d ? d->attr & ATTR_INTEG : 0;
}

static void do_create(struct kunit *test, struct run *r, const char *path, u32 size)
{
	struct ent *x;
	u32 i;

	KUNIT_ASSERT_EQ(test, run_op(r, WS_CREATE, path, NULL, size, 0), 0);
	tree_touch(&r->t, path, r->now);
	x = tree_add(&r->t, path + 1);
	x->fresh = true;
	for (i = 0; i < 4; i++)
		x->t[i] = r->now;
	x->attr = ATTR_ARCHIVE | tree_down(&r->t, path);
	x->size = size;
}

static int do_mkdir(struct run *r, const char *path)
{
	struct ent *x;
	int ret = run_op(r, WS_MKDIR, path, NULL, 0, 0);
	u32 i;

	if (ret)
		return ret;
	tree_touch(&r->t, path, r->now);
	x = tree_add(&r->t, path + 1);
	x->dir = true;
	x->fresh = true;
	for (i = 0; i < 4; i++)
		x->t[i] = r->now;
	x->attr = 0x10 | tree_down(&r->t, path);
	return 0;
}

static void do_delete(struct kunit *test, struct run *r, const char *path)
{
	KUNIT_ASSERT_EQ(test, run_op(r, WS_DELETE, path, NULL, 0, 0), 0);
	tree_del(&r->t, path, r->now);
}

static void do_rmdir(struct kunit *test, struct run *r, const char *path)
{
	KUNIT_ASSERT_EQ(test, run_op(r, WS_RMDIR, path, NULL, 0, 0), 0);
	tree_del(&r->t, path, r->now);
}

static void do_move(struct kunit *test, struct run *r, const char *path,
		    const char *dst)
{
	r->now += 1000;
	r->ops++;
	KUNIT_ASSERT_EQ(test, core_move(test, r->s, path, dst, r->now), 0);
	tree_move(&r->t, path, dst, r->now);
}

/* New data at the end: its identity stays, its bytes are taken as they are */
static void do_append(struct kunit *test, struct run *r, const char *path, u32 len)
{
	struct ent *x = tree_find(&r->t, path);

	KUNIT_ASSERT_EQ(test, run_op(r, WS_APPEND, path, NULL, len, 0), 0);
	x->t[1] = r->now;
	x->t[2] = r->now;
	x->size += len;
	x->data = true;
}

/* A folder to work in: the first one of the volume, or the root */
static void work_dir(struct run *r, char *path, size_t len)
{
	u32 i;

	for (i = 0; i <= r->t.n; i++) {
		const struct ent *x = i < r->t.n ? &r->t.e[i] : NULL;

		if (x && (!x->dir || x->tag || strchr(x->path, '/') ||
			  (x->attr & (ATTR_INTEG | 1)) || strstr(x->path, "case")))
			continue;
		snprintf(path, len, "%s%s", x ? "/" : "", x ? x->path : "");
		return;
	}
}

/* The rows of file @path: its name row and the 0x20 row that names it */
static void rows_of(struct kunit *test, struct ws *s, const char *path,
		    struct file *name, struct file *id)
{
	struct file *key = calloc(1, sizeof(*key));
	const char *n = strrchr(path, '/');
	struct refs_volume *vol;
	char up[700];

	KUNIT_ASSERT_NOT_NULL(test, key);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	snprintf(up, sizeof(up), "%.*s", (int)(n - path), path);
	name_row(key, dir_of(test, s, up), n + 1, 1);
	row_now(test, vol, key->dir, key, name);
	key->klen = 24;
	memset(key->key, 0, 24);
	key->key[0] = 0x20;
	key->key[3] = 0x80;
	memcpy(key->key + 8, name->rec + SI + 0x28, 16);
	row_now(test, vol, key->dir, key, id);
	refs_volume_close(vol);
	free(key);
}

/* The 0x20 row's value names @path */
static void id_names(struct kunit *test, const struct file *id, const char *path)
{
	const char *n = strrchr(path, '/') + 1;
	u32 nb = 2 * (u32)strlen(n), i;

	KUNIT_EXPECT_EQ(test, id->flags, 0);
	KUNIT_ASSERT_EQ(test, id->len, (12 + nb + 7) / 8 * 8);
	KUNIT_EXPECT_EQ(test, refs_le64(id->rec), 0ULL);
	KUNIT_EXPECT_EQ(test, refs_le16(id->rec + 8), 12);
	KUNIT_EXPECT_EQ(test, refs_le16(id->rec + 10), nb);
	for (i = 0; i < nb / 2; i++)
		KUNIT_EXPECT_EQ(test, refs_le16(id->rec + 12 + 2 * i), (u8)n[i]);
	for (i = 12 + nb; i < id->len; i++)
		KUNIT_EXPECT_EQ(test, id->rec[i], 0);
}

/*
 * The rows of a renamed and of a replacing file, the counters of the folder,
 * and the clusters of files that are gone (F-V1X-053, F-V1X-046, FR-029)
 */
static void w1x_ns_file(struct kunit *test)
{
	struct file *a = calloc(4, sizeof(*a));
	struct vol v[MAX_VOLS];
	u32 nv, i;

	KUNIT_ASSERT_NOT_NULL(test, a);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], one[300], two[300], cased[300], big[300];
		u8 obj[2][64], own[2][8];
		struct refs_volume *vol;
		struct run r;
		u64 dir, free0;
		u32 olen;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		snprintf(one, sizeof(one), "%s/ns one.txt", d);
		snprintf(two, sizeof(two), "%s/ns a second, longer name", d);
		snprintf(cased, sizeof(cased), "%s/NS A SECOND, longer Name", d);
		snprintf(big, sizeof(big), "%s/ns big.bin", d);
		dir = dir_of(test, r.s, d);
		do_create(test, &r, one, 100000);
		do_create(test, &r, big, 5);
		run_commit(test, &r);
		run_commit(test, &r);
		free0 = refs_w1x_free_pages(r.s->w.al1);
		olen = obj_now(test, r.s, dir, obj[0]);
		own_key(&a[2], dir);
		KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
		row_now(test, vol, dir, &a[2], &a[3]);
		memcpy(own[0], a[3].rec + SI + 0x68, 8);
		refs_volume_close(vol);

		rows_of(test, r.s, one, &a[0], &a[1]);
		KUNIT_EXPECT_EQ(test, a[0].flags, 8);
		do_move(test, &r, one, two);
		run_commit(test, &r);
		rows_of(test, r.s, two, &a[2], &a[3]);
		/* the record with a new change time, in a row without the flag */
		KUNIT_EXPECT_EQ(test, a[2].flags, 0);
		refs_put_le64(a[0].rec + SI + 0x10, r.now);
		journal_words(test, r.s, a[0].rec, a[2].rec);
		KUNIT_EXPECT_EQ(test, a[2].len, a[0].len);
		KUNIT_EXPECT_TRUE(test, !memcmp(a[2].rec, a[0].rec, a[0].len));
		id_names(test, &a[3], two);
		/* nothing to do, then only another case */
		KUNIT_EXPECT_EQ(test, core_move(test, r.s, two, two, r.now), 0);
		KUNIT_EXPECT_EQ(test, r.s->w.tx->ndirty, 0);
		do_move(test, &r, two, cased);
		run_commit(test, &r);
		rows_of(test, r.s, cased, &a[2], &a[3]);
		id_names(test, &a[3], cased);
		do_move(test, &r, cased, two);

		/* over another file, before and after a commit of either */
		do_create(test, &r, one, 200000);
		run_commit(test, &r);
		do_move(test, &r, two, one);
		run_commit(test, &r);
		rows_of(test, r.s, one, &a[2], &a[3]);
		KUNIT_EXPECT_EQ(test, a[2].flags, 0);
		id_names(test, &a[3], one);
		do_create(test, &r, two, 70000);
		do_move(test, &r, one, two);
		do_move(test, &r, two, big);
		run_commit(test, &r);
		do_delete(test, &r, big);
		do_create(test, &r, one, 100000);
		do_create(test, &r, big, 5);
		run_commit(test, &r);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(r.s->w.al1), free0);
		/* only the creates count up */
		KUNIT_EXPECT_EQ(test, obj_now(test, r.s, dir, obj[1]), olen);
		if (olen == 48)
			KUNIT_EXPECT_EQ(test, refs_le64(obj[1] + 0x28),
					refs_le64(obj[0] + 0x28) + 4);
		KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
		own_key(&a[2], dir);
		row_now(test, vol, dir, &a[2], &a[3]);
		refs_volume_close(vol);
		KUNIT_EXPECT_EQ(test, refs_le64(a[3].rec + SI + 0x68),
				refs_le64(own[0]) + 4);
		/* made and gone in one transaction */
		do_delete(test, &r, one);
		do_create(test, &r, one, 3 * CS);
		do_delete(test, &r, one);
		do_delete(test, &r, big);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(r.s->w.al1), free0 + 3);
		printf("        # %s: %u operations in \"%s\"\n", v[i].name, r.ops, d);
		run_stop(test, &r);
	}
	free(a);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

#define LEAF_FILES	60	/* several leaves of 14 records */

/* Files go one by one, the last of a leaf too, until the folder is as it was */
static void w1x_ns_leaves(struct kunit *test)
{
	static const u32 step[] = { 1, 59, 7 };	/* down, up, mixed */
	struct vol v[MAX_VOLS];
	u32 nv, i, k, j;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], path[300];
		struct run r;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		for (j = 0; j < ARRAY_SIZE(step); j++) {
			for (k = 0; k < LEAF_FILES; k++) {
				snprintf(path, sizeof(path), "%s/leaf %02u", d, k);
				do_create(test, &r, path, k % 3 ? 0 : 1);
			}
			run_commit(test, &r);
			for (k = 1; k <= LEAF_FILES; k++) {
				snprintf(path, sizeof(path), "%s/leaf %02u", d,
					 k * step[j] % LEAF_FILES);
				do_delete(test, &r, path);
				if (v[i].built ? k % 5 == 0 : k % 30 == 0)
					run_commit(test, &r);
			}
		}
		run_stop(test, &r);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* What an open file and the refused cases answer, with nothing changed */
static void w1x_ns_refused(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f)), *t = calloc(1, sizeof(*t));
	struct vol v[MAX_VOLS];
	u32 nv, i;

	KUNIT_ASSERT_TRUE(test, f && t);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		const struct ws_op hold = { .kind = WS_HOLD, .via = 0 };
		const struct ws_op shut = { .kind = WS_CLOSE, .via = 0 };
		struct ws_op op = hold;
		char d[256], a[300], b[300], c[300];
		struct refs_wns_ctx ctx;
		struct run r;
		u8 vkey;

		run_start(test, &r, v[i].dev);
		vkey = refs_wver_key(r.s->w.tx->pc->v);
		work_dir(&r, d, sizeof(d));
		snprintf(a, sizeof(a), "%s/ns a", d);
		snprintf(b, sizeof(b), "%s/ns b", d);
		snprintf(c, sizeof(c), "%s/ns c", d);
		do_create(test, &r, a, 10);
		do_create(test, &r, b, 100000);
		run_commit(test, &r);

		/* no name, no such folder, no link, a name 1.2 has no place for */
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_DELETE, c, NULL, 0, 0), -ENOENT);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RENAME, c, a, 0, 0), -ENOENT);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_LINK, a, c, 0, 0), -EPERM);
		name_row(f, dir_of(test, r.s, d), "ns a", 1);
		new_name(t, f->dir, "ns ", 0x00FF);
		refs_wsess_ctx(&r.s->w, &ctx);
		if (vkey == REFS_WVER_12)
			KUNIT_EXPECT_EQ(test, refs_wns_rename(r.s->w.tx, &ctx, f->dir,
							      NAME(f), UNITS(f), NAME(t),
							      UNITS(t), NOW), -EINVAL);
		untouched_since(test, r.s);

		/* an open file is not replaced; unlinked it is there until closed */
		op.path = b;
		KUNIT_ASSERT_EQ(test, ws_do(r.s, &op), 0);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RENAME, a, b, 0, 0), -EBUSY);
		untouched_since(test, r.s);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_DELETE, b, NULL, 0, 0), 0);
		KUNIT_EXPECT_EQ(test, r.s->w.tx->ndirty, 0);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_DELETE, b, NULL, 0, 0), -ENOENT);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RENAME, a, b, 0, 0), -EBUSY);
		KUNIT_EXPECT_EQ(test, ws_do(r.s, &shut), 0);
		r.now = r.s->now;
		tree_del(&r.t, b, r.now);
		run_commit(test, &r);
		/* an open file moves on under its new name */
		op.path = a;
		KUNIT_ASSERT_EQ(test, ws_do(r.s, &op), 0);
		KUNIT_ASSERT_EQ(test, run_op(&r, WS_RENAME, a, b, 0, 0), 0);
		tree_move(&r.t, a, b, r.now);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_DELETE, b, NULL, 0, 0), 0);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, ws_do(r.s, &shut), 0);
		r.now = r.s->now;
		tree_del(&r.t, b, r.now);
		run_commit(test, &r);

		/* a 0x20 row that names another file: damage, nothing changes */
		do_create(test, &r, a, 10);
		do_create(test, &r, b, 10);
		run_commit(test, &r);
		rows_of(test, r.s, a, f, t);
		t->rec[12] ^= 1;
		KUNIT_ASSERT_EQ(test, row_do(r.s, f->dir, t->key, t->klen, t->rec,
					     t->len, true, 0), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(r.s), 0);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_DELETE, a, NULL, 0, 0),
				-REFS_EFSCORRUPTED);
		untouched_since(test, r.s);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RENAME, a, c, 0, 0),
				-REFS_EFSCORRUPTED);
		untouched_since(test, r.s);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RENAME, b, a, 0, 0),
				-REFS_EFSCORRUPTED);
		untouched_since(test, r.s);
		t->rec[12] ^= 1;
		KUNIT_ASSERT_EQ(test, row_do(r.s, f->dir, t->key, t->klen, t->rec,
					     t->len, true, 0), 0);
		run_stop(test, &r);
	}
	free(f);
	free(t);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* rename (the same folder) or move, with a commit where the room asks for one */
static int move_at(struct ws *s, const struct file *f, const struct file *t)
{
	struct refs_wns_ctx c;
	int ret;

	do {
		refs_wsess_ctx(&s->w, &c);
		ret = f->dir == t->dir ?
		      refs_wns_rename(s->w.tx, &c, f->dir, NAME(f), UNITS(f),
				      NAME(t), UNITS(t), NOW) :
		      refs_wns_move(s->w.tx, &c, f->dir, NAME(f), UNITS(f), t->dir,
				    NAME(t), UNITS(t), NOW);
		ret = refs_wsess_done(&s->w, ret, 0);
	} while (ret == -EAGAIN && !ws_commit(s));
	return ret;
}

static int make_at(struct ws *s, const struct file *f, bool dir)
{
	struct refs_wns_new nw;
	u64 id;
	int ret;

	do {
		ret = dir ? mkdir_at(s, f, NOW, &id) : create_at(s, f, NOW, &nw);
	} while (ret == -EAGAIN && !ws_commit(s));
	return ret;
}

/* The pairs of rb_case_pair() are those of the volume's table and that of 3.x */
static void pairs_of(struct kunit *test, struct refs_dev *dev)
{
	u16 *up1, *up3 = calloc(0x10000, sizeof(*up3)), low, up;
	struct refs_volume *vol;
	u32 c, n = 0;

	KUNIT_ASSERT_NOT_NULL(test, up3);
	refs_mkfs_upcase_map(up3);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_upcase_load(vol, &up1), 0);
	for (c = 0; c < 0x10000; c++) {
		if (up1[c] == up3[c] || up1[c] == c)
			continue;
		KUNIT_ASSERT_TRUE(test, rb_case_pair(n++, &low, &up));
		KUNIT_EXPECT_EQ(test, low, c);
		KUNIT_EXPECT_EQ(test, up, up1[c]);
		KUNIT_EXPECT_EQ(test, up1[up], up);
		KUNIT_EXPECT_EQ(test, up3[up], low);
	}
	KUNIT_EXPECT_FALSE(test, rb_case_pair(n, &low, &up));
	refs_upcase_free(up1);
	refs_volume_close(vol);
	free(up3);
}

/*
 * All 113 pairs, both members (FR-034, owner 2026-12-26): on 1.2 no new name
 * with the lower-case one, by create, mkdir, rename or move, and nothing
 * changes; the upper-case one, and both on 1.1, are ordinary names.
 */
static void w1x_names_lower(struct kunit *test)
{
	struct file *f = calloc(6, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct file *plain = f, *away = f + 1, *lo = f + 2, *hi = f + 3;
		struct file *dlo = f + 4, *dhi = f + 5;
		struct ws *s = calloc(1, sizeof(*s));
		struct look l;
		char name[24];
		u16 low, up;
		bool v12;
		u64 dir;

		KUNIT_ASSERT_NOT_NULL(test, s);
		if (!v[i].built)
			pairs_of(test, v[i].dev);
		start(test, s, v[i].dev);
		v12 = refs_wver_key(s->w.tx->pc->v) == REFS_WVER_12;
		name_row(away, 0x600, "pair folder", 1);
		KUNIT_ASSERT_EQ(test, mkdir_at(s, away, NOW, &dir), 0);
		name_row(plain, 0x600, "pair plain", 1);
		KUNIT_ASSERT_EQ(test, make_at(s, plain, false), 0);
		name_row(away, dir, "pair plain", 1);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (k = 0; rb_case_pair(k, &low, &up); k++) {
			snprintf(name, sizeof(name), "pair %u ", k);
			new_name(lo, 0x600, name, low);
			new_name(hi, 0x600, name, up);
			new_name(dlo, dir, name, low);
			new_name(dhi, dir, name, up);
			if (v12) {
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				KUNIT_EXPECT_EQ(test, make_at(s, lo, false), -EINVAL);
				KUNIT_EXPECT_EQ(test, make_at(s, lo, true), -EINVAL);
				KUNIT_EXPECT_EQ(test, move_at(s, plain, lo), -EINVAL);
				KUNIT_EXPECT_EQ(test, move_at(s, plain, dlo), -EINVAL);
				untouched_since(test, s);
			}
			KUNIT_EXPECT_EQ(test, make_at(s, hi, k & 1), 0);
			hi->key[2] = k & 1 ? 2 : 1;
			/* the builder's table maps ASCII only */
			if (!v12 && !v[i].built)
				KUNIT_EXPECT_EQ(test, make_at(s, lo, false), -EEXIST);
			KUNIT_EXPECT_EQ(test, move_at(s, hi, lo), v12 ? -EINVAL : 0);
			lo->key[2] = hi->key[2];
			if (!v12)
				KUNIT_EXPECT_EQ(test, move_at(s, lo, hi), 0);
			KUNIT_EXPECT_EQ(test, move_at(s, plain, dhi), 0);
			KUNIT_EXPECT_EQ(test, move_at(s, dhi, dlo), v12 ? -EINVAL : 0);
			KUNIT_EXPECT_EQ(test, move_at(s, v12 ? dhi : dlo, plain), 0);
		}
		KUNIT_EXPECT_EQ(test, k, 113);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &l);
		KUNIT_EXPECT_STREQ(test, l.c.first, "");
		KUNIT_EXPECT_EQ(test, l.c.errors, 0);
		free(l.text);
		ws_free(s);
		free(s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

#define MAX_OLD		1024

/*
 * The names Server 2012 R2 made itself with a lower-case member: moved with it
 * no, another attribute, a rename to a good name, a delete and the data yes
 */
static void w1x_names_old(struct kunit *test)
{
	struct file *t = calloc(1, sizeof(*t));
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	KUNIT_ASSERT_NOT_NULL(test, t);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 2; i < nv; i++) {
		struct file *p = calloc(MAX_OLD, sizeof(*p));
		struct walk w = { .f = p, .max = MAX_OLD, .empty = true };
		struct ws *s = calloc(1, sizeof(*s));
		u32 n = 0, gone = 0, was, now;
		struct refs_volume *vol;
		struct look a, b;
		char good[24];
		u64 dir;

		KUNIT_ASSERT_TRUE(test, s && p);
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, NULL, &vol), 0);
		w.vol = vol;
		KUNIT_ASSERT_EQ(test, refs_obj_iter(vol, dir_cb, &w), 0);
		start(test, s, v[i].dev);
		if (refs_wver_key(&vol->vbr) == REFS_WVER_11)
			w.n = 0;
		look_at(test, v[i].dev, &a);
		was = entries(a.text);
		name_row(t, 0x600, "old names", 1);
		KUNIT_ASSERT_EQ(test, mkdir_at(s, t, NOW, &dir), 0);
		for (k = 0; k < w.n; k++) {
			struct file *f = &p[k];

			if (!refs_wname_lower_pair(NAME(f), UNITS(f)))
				continue;
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			memcpy(t, f, sizeof(*t));
			t->dir = dir;
			KUNIT_EXPECT_EQ(test, move_at(s, f, t), -EINVAL);
			untouched_since(test, s);
			KUNIT_EXPECT_EQ(test, set_attr(s, f, 0x2, NOW), 0);
			snprintf(good, sizeof(good), "good %u", n);
			name_row(t, n % 3 ? f->dir : dir, good, 1);
			if (n++ % 3 < 2) {
				KUNIT_EXPECT_EQ(test, move_at(s, f, t), 0);
			} else {
				KUNIT_EXPECT_EQ(test, delete_at(s, f, NOW), 0);
				gone++;
			}
		}
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, &b);
		now = entries(b.text);
		KUNIT_EXPECT_STREQ(test, b.c.first, "");
		KUNIT_EXPECT_EQ(test, b.c.errors, 0);
		KUNIT_EXPECT_EQ(test, now, was + 1 - gone);
		if (n)
			printf("        # %s: %u old names, %u deleted, the others renamed\n",
			       v[i].name, n, gone);
		free(a.text);
		free(b.text);
		refs_volume_close(vol);
		ws_free(s);
		free(s);
		free(p);
	}
	free(t);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* Renames, replaces and deletes, cut at every write: one of the commits */
static void w1x_ns_cuts(struct kunit *test)
{
	static const char * const name[] = {
		"/cut a.bin", "/cut b.bin", "/a cut", "/z cut", "/m cut, a longer name" };
	struct vol v[MAX_VOLS];
	u32 nv, i, k, states = 0;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct snaps l = {};
		struct look first;
		struct run r;
		char path[64];

		look_at(test, v[i].dev, &first);
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			continue;
		}
		l.text[l.n++] = first.text;
		run_start(test, &r, v[i].dev);
		for (k = 0; k < 30; k++) {
			snprintf(path, sizeof(path), "/fill %02u", k);
			do_create(test, &r, path, 0);
		}
		do_create(test, &r, name[0], 70000);
		do_create(test, &r, name[1], 10);
		snap(test, r.s, &l);
		do_move(test, &r, name[0], name[2]);
		snap(test, r.s, &l);
		do_move(test, &r, name[1], name[4]);
		do_move(test, &r, name[2], name[3]);
		snap(test, r.s, &l);
		do_move(test, &r, name[3], "/Z CUT");
		snap(test, r.s, &l);
		do_move(test, &r, "/z cut", name[4]);
		snap(test, r.s, &l);
		for (k = 0; k < 30; k++) {
			snprintf(path, sizeof(path), "/fill %02u", k);
			do_delete(test, &r, path);
			if (k % 10 == 9)
				snap(test, r.s, &l);
		}
		do_delete(test, &r, name[4]);
		if (v[i].built)
			do_move(test, &r, "/Docs", "/A new name for Docs");
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
		states += cuts_ok(test, r.s, v[i].dev, &l);
		snaps_put(&l);
		run_stop(test, &r);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The same for folders */
static void w1x_ns_dir_cuts(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, states = 0;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct snaps l = {};
		struct look first;
		char name[210];
		struct run r;

		look_at(test, v[i].dev, &first);
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			continue;
		}
		l.text[l.n++] = first.text;
		run_start(test, &r, v[i].dev);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut one"), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut two"), 0);
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut one/deep"), 0);
		/* a file in a new folder commits the folder first, as on 3.x */
		snap(test, r.s, &l);
		do_create(test, &r, "/cut one/deep/file", 0);
		snap(test, r.s, &l);
		do_move(test, &r, "/cut one/deep", "/cut two/deep");
		snap(test, r.s, &l);
		do_move(test, &r, "/cut two/deep", "/cut one/other");
		snap(test, r.s, &l);
		do_move(test, &r, "/cut one/other", "/cut two/deep");
		snap(test, r.s, &l);
		do_move(test, &r, "/cut two", "/cut 2");
		do_rmdir(test, &r, "/cut one");
		snap(test, r.s, &l);
		/* a name that does not fit the record */
		memset(name, 'n', sizeof(name));
		name[0] = '/';
		name[201] = 0;
		do_move(test, &r, "/cut 2/deep", name);
		snap(test, r.s, &l);
		do_move(test, &r, name, "/cut 2/deep");
		snap(test, r.s, &l);
		/* rmdir commits what changed in the folder first */
		do_delete(test, &r, "/cut 2/deep/file");
		snap(test, r.s, &l);
		do_rmdir(test, &r, "/cut 2/deep");
		snap(test, r.s, &l);
		do_rmdir(test, &r, "/cut 2");
		snap(test, r.s, &l);
		/* again, from the start and by a rename */
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, name), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut one"), 0);
		snap(test, r.s, &l);
		do_move(test, &r, name, "/cut two");
		name[1] = 'm';
		do_move(test, &r, "/cut one", name);
		snap(test, r.s, &l);
		do_rmdir(test, &r, name);
		do_rmdir(test, &r, "/cut two");
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
		states += cuts_ok(test, r.s, v[i].dev, &l);
		snaps_put(&l);
		run_stop(test, &r);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- folders: rename, move, rmdir (T061) ---- */

struct attr_find {
	u32 type;
	u8 key[600];
	u8 val[700];
	u32 len;
	u32 n;
};

static int attr_cb(void *ctx, const struct refs_row *row)
{
	struct attr_find *a = ctx;

	if (refs_le16(row->key + 8) != a->type || row->val_len > sizeof(a->val) ||
	    row->key_len > sizeof(a->key))
		return 0;
	memcpy(a->key, row->key, row->key_len);
	memcpy(a->val, row->val, row->val_len);
	a->len = row->val_len;
	a->n++;
	return 0;
}

/* The one attribute row of @type in the record @own */
static void attr_of(struct kunit *test, struct refs_volume *vol,
		    const struct file *own, u32 type, struct attr_find *a)
{
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .table_id = own->dir, .emb = (u8 *)own->rec,
			       .emb_len = own->len };

	memset(a, 0, sizeof(*a));
	a->type = type;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, attr_cb, a, NULL), 0);
	KUNIT_ASSERT_EQ(test, a->n, 1);
}

/* A folder's row in @up and its own record, as committed */
static void folder_rows(struct kunit *test, struct ws *s, const char *path,
			struct file *ref, struct file *own)
{
	const char *n = strrchr(path, '/');
	struct file *key = calloc(1, sizeof(*key));
	struct refs_volume *vol;
	char up[700];
	u64 dir;

	KUNIT_ASSERT_NOT_NULL(test, key);
	snprintf(up, sizeof(up), "%.*s", (int)(n - path), path);
	dir = dir_of(test, s, up);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	name_row(key, dir, n + 1, 2);
	row_now(test, vol, dir, key, ref);
	own_key(key, refs_le64(ref->rec));
	row_now(test, vol, refs_le64(ref->rec), key, own);
	refs_volume_close(vol);
	free(key);
}

/* Has table 3 the row (@parent, @child) */
static bool pc_row(struct kunit *test, struct ws *s, u64 parent, u64 child)
{
	bool has = false;

	KUNIT_ASSERT_EQ(test, refs_pc_has(s->w.tx, parent, child, &has), 0);
	return has;
}

/*
 * Folder @was, with rows @ref and @own of before, is @path now: its row with
 * the plain directory bit, its record with a new 0x38 row, nothing else
 * (F-V1X-060), and its parent-child row on 1.2
 */
static void folder_is(struct kunit *test, struct run *r, const char *path,
		      const struct file *ref, const struct file *own)
{
	struct file *nr = calloc(1, sizeof(*nr)), *no = calloc(1, sizeof(*no));
	struct attr_find *a = calloc(2, sizeof(*a)), *b = a + 1;
	const char *n = strrchr(path, '/') + 1;
	u64 sub = refs_le64(ref->rec);
	struct refs_volume *vol;
	u32 nb = 2 * (u32)strlen(n), i, attr;
	u8 head[0xA8];

	KUNIT_ASSERT_TRUE(test, nr && no && a);
	folder_rows(test, r->s, path, nr, no);
	attr = refs_le32(ref->rec + REF_ATTR) | 0x10;
	KUNIT_EXPECT_EQ(test, refs_le32(nr->rec + REF_ATTR), attr);
	KUNIT_EXPECT_EQ(test, nr->flags, ref->flags);
	KUNIT_EXPECT_TRUE(test, !memcmp(nr->rec, ref->rec, REF_ATTR));
	KUNIT_EXPECT_TRUE(test, !memcmp(nr->rec + REF_ATTR + 4, ref->rec + REF_ATTR + 4,
					72 - REF_ATTR - 4));
	KUNIT_EXPECT_EQ(test, no->flags, own->flags);
	KUNIT_ASSERT_EQ(test, no->len, REFS_W1X_REC_LEN);
	memcpy(head, own->rec, sizeof(head));
	journal_words(test, r->s, head, no->rec);
	KUNIT_EXPECT_TRUE(test, !memcmp(no->rec, head, sizeof(head)));
	KUNIT_ASSERT_EQ(test, refs_volume_open(r->s->ov, NULL, &vol), 0);
	attr_of(test, vol, own, 0x90, a);
	attr_of(test, vol, no, 0x90, b);
	KUNIT_EXPECT_TRUE(test, a->len == b->len && !memcmp(a->val, b->val, a->len));
	attr_of(test, vol, no, 0x38, b);
	refs_volume_close(vol);
	KUNIT_ASSERT_EQ(test, b->len, (0x5A + nb + 7) / 8 * 8 + 4);
	KUNIT_EXPECT_EQ(test, refs_le64(b->key), b->len);
	KUNIT_EXPECT_EQ(test, refs_le32(b->val), 0U);
	KUNIT_EXPECT_EQ(test, refs_le32(b->val + 4), 0x52 + nb);
	KUNIT_EXPECT_EQ(test, refs_le32(b->val + 8), 0x1000CU);
	KUNIT_EXPECT_EQ(test, refs_le64(b->val + 0x0C), nr->dir);
	KUNIT_EXPECT_EQ(test, refs_le64(b->val + 0x14), 0ULL);
	KUNIT_EXPECT_TRUE(test, !memcmp(b->val + 0x1C, ref->rec + REF_TIMES, 32));
	KUNIT_EXPECT_EQ(test, refs_le32(b->val + 0x4C), attr);
	KUNIT_EXPECT_EQ(test, refs_le32(b->val + 0x50), refs_le32(ref->rec + 0x44));
	KUNIT_EXPECT_EQ(test, refs_le32(b->val + 0x54), nb / 2);
	KUNIT_EXPECT_EQ(test, refs_le16(b->val + 0x5A), 0x30);
	KUNIT_EXPECT_EQ(test, refs_le16(b->val + 0x5C), 2);
	for (i = 0; i < nb / 2; i++)
		KUNIT_EXPECT_EQ(test, refs_le16(b->val + 0x5E + 2 * i), (u8)n[i]);
	KUNIT_EXPECT_EQ(test, pc_row(test, r->s, nr->dir, sub),
			refs_wver_key(r->s->w.tx->pc->v) == REFS_WVER_12);
	free(nr);
	free(no);
	free(a);
}

#define FEW_FILES	100	/* in a folder the test empties */

static bool ascii(const char *s)
{
	for (; *s; s++)
		if (*s < ' ' || *s > '~' || *s == '\\')
			return false;
	return true;
}

/*
 * @plain: the first folder with only plain files in it, at any depth; else
 * the first one of the root with a folder in it; "" for none
 */
static void pick_dir(struct kunit *test, struct run *r, bool plain, char *path,
		     size_t len)
{
	u32 i, k;

	path[0] = 0;
	for (i = 0; i < r->t.n; i++) {
		const struct ent *x = &r->t.e[i];
		size_t l = strlen(x->path);
		u32 files = 0, dirs = 0, odd = 0;

		if (!x->dir || x->tag || (!plain && strchr(x->path, '/')) ||
		    (x->attr & (ATTR_INTEG | 1)) || !ascii(x->path))
			continue;
		for (k = 0; k < r->t.n; k++) {
			const struct ent *y = &r->t.e[k];

			if (strncmp(y->path, x->path, l) || y->path[l] != '/')
				continue;
			dirs += y->dir;
			files += !y->dir;
			odd += y->tag || (y->attr & 1) ||
			       (!y->dir && y->id.dir != x->id.dir) ||
			       !ascii(y->path);
		}
		if (plain ? dirs || odd || files > FEW_FILES : !dirs)
			continue;
		snprintf(path, len, "/%s", x->path);
		return;
	}
}

static void w1x_ns_folder(struct kunit *test)
{
	struct file *ref = calloc(2, sizeof(*ref)), *own = calloc(2, sizeof(*own));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, both = 0;

	KUNIT_ASSERT_TRUE(test, ref && own);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[700], from[700], up[256], to[300], back[300], path[600];
		struct run r;
		u64 sub, free0;
		u32 files = 0;

		run_start(test, &r, v[i].dev);
		pick_dir(test, &r, false, up, sizeof(up));
		if (up[0]) {
			/* one with a folder in it: into itself, and not empty */
			for (k = 0; k < r.t.n; k++)
				if (r.t.e[k].dir && !r.t.e[k].tag &&
				    ascii(r.t.e[k].path) &&
				    !strncmp(r.t.e[k].path, up + 1, strlen(up) - 1) &&
				    r.t.e[k].path[strlen(up) - 1] == '/')
					break;
			if (k < r.t.n) {
				snprintf(path, sizeof(path), "/%s/%s", r.t.e[k].path,
					 up + 1);
				KUNIT_EXPECT_EQ(test, core_move(test, r.s, up, path,
								NOW), -EINVAL);
			}
			snprintf(path, sizeof(path), "%s/%s", up, up + 1);
			KUNIT_EXPECT_EQ(test, core_move(test, r.s, up, path, NOW),
					-EINVAL);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, up, NULL, 0, 0),
					-ENOTEMPTY);
			untouched_since(test, r.s);
			folder_rows(test, r.s, up, &ref[0], &own[0]);
			snprintf(to, sizeof(to), "/ns renamed %s", up + 1);
			do_move(test, &r, up, to);
			run_commit(test, &r);
			folder_is(test, &r, to, &ref[0], &own[0]);
			/* another case, then the old name again */
			snprintf(back, sizeof(back), "/NS Renamed %s", up + 1);
			do_move(test, &r, to, back);
			do_move(test, &r, back, up);
			run_commit(test, &r);
			folder_is(test, &r, up, &ref[0], &own[0]);
		}
		pick_dir(test, &r, true, d, sizeof(d));
		snprintf(from, sizeof(from), "%.*s",
			 d[0] ? (int)(strrchr(d, '/') - d) : 0, d);
		if (d[0]) {
			/* from the root into the other folder, or up into the root */
			const char *into = from[0] ? "" : up;
			u64 fd = dir_of(test, r.s, from), td = dir_of(test, r.s, into);

			for (k = 0; k < r.t.n; k++)
				files += !strncmp(r.t.e[k].path, d + 1, strlen(d) - 1) &&
					 r.t.e[k].path[strlen(d) - 1] == '/';
			folder_rows(test, r.s, d, &ref[0], &own[0]);
			sub = refs_le64(ref[0].rec);
			snprintf(path, sizeof(path), "%s%s", into,
				 fd == td ? "/ns moved" : strrchr(d, '/'));
			do_move(test, &r, d, path);
			run_commit(test, &r);
			folder_is(test, &r, path, &ref[0], &own[0]);
			KUNIT_EXPECT_TRUE(test, fd == td || !pc_row(test, r.s, fd, sub));
			do_move(test, &r, path, d);
			KUNIT_EXPECT_TRUE(test, fd == td || !pc_row(test, r.s, td, sub));
			/* both at once: another folder and another name */
			if (fd != td) {
				snprintf(to, sizeof(to), "%s/both new", into);
				do_move(test, &r, d, to);
				run_commit(test, &r);
				folder_is(test, &r, to, &ref[0], &own[0]);
				KUNIT_EXPECT_FALSE(test, pc_row(test, r.s, fd, sub));
				do_move(test, &r, to, d);
				run_commit(test, &r);
				folder_is(test, &r, d, &ref[0], &own[0]);
				both++;
			}
			do_move(test, &r, d, path);
			run_commit(test, &r);
			/* emptied file by file, and gone */
			snprintf(d, sizeof(d), "%s/", path);
			if (files)
				KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, path, NULL, 0,
							     0), -ENOTEMPTY);
			for (k = 0; k < r.t.n;) {
				char one[600];

				if (strncmp(r.t.e[k].path, d + 1, strlen(d) - 1)) {
					k++;
					continue;
				}
				snprintf(one, sizeof(one), "/%s", r.t.e[k].path);
				do_delete(test, &r, one);
			}
			run_commit(test, &r);
			run_commit(test, &r);
			free0 = refs_w1x_free_pages(r.s->w.al1);
			do_create(test, &r, strcat(d, "one more"), CS);
			do_delete(test, &r, d);
			do_rmdir(test, &r, path);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, path, NULL, 0, 0),
					-ENOENT);
			run_commit(test, &r);
			KUNIT_EXPECT_TRUE(test, refs_w1x_free_pages(r.s->w.al1) >
						free0);
			KUNIT_EXPECT_FALSE(test, pc_row(test, r.s, fd, sub));
			KUNIT_EXPECT_FALSE(test, pc_row(test, r.s, td, sub));
			KUNIT_EXPECT_EQ(test, refs_wobj_get(r.s->w.tx, sub, ref[0].rec,
							    sizeof(ref[0].rec), &files,
							    NULL), -ENOENT);
		}
		printf("        # %s: %u operations, \"%s\" and \"%s\"\n", v[i].name,
		       r.ops, up, d);
		run_stop(test, &r);
	}
	KUNIT_EXPECT_GE(test, both, 2);
	free(ref);
	free(own);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- the read-only attribute and reparse points (T101, T102) ---- */

/* The answers of F-V1X-055, and nothing changed by a refused call */
static void w1x_ns_readonly(struct kunit *test)
{
	static const char moved[] = "/ns read-only folder";
	struct vol v[MAX_VOLS];
	u32 nv, i;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], ro[300], rw[300], to[300], cased[300];
		struct ent *x;
		struct run r;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		snprintf(ro, sizeof(ro), "%s/ns ro.txt", d);
		snprintf(rw, sizeof(rw), "%s/ns rw.txt", d);
		snprintf(to, sizeof(to), "%s/ns to.txt", d);
		snprintf(cased, sizeof(cased), "%s/NS TO.txt", d);
		do_create(test, &r, ro, 100);
		do_create(test, &r, rw, 100);
		KUNIT_ASSERT_EQ(test, run_op(&r, WS_ATTRIB, ro, NULL, 0x21, 0), 0);
		x = tree_find(&r.t, ro);
		x->attr |= 1;
		x->t[2] = r.now;
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_DELETE, ro, NULL, 0, 0), -EPERM);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RENAME, rw, ro, 0, 0), -EPERM);
		untouched_since(test, r.s);
		/* its own renames, and itself as the source over another */
		do_move(test, &r, ro, to);
		do_move(test, &r, to, cased);
		do_move(test, &r, cased, rw);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_DELETE, rw, NULL, 0, 0), -EPERM);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_ATTRIB, rw, NULL, 0x20, 0), 0);
		x = tree_find(&r.t, rw);
		x->attr &= ~1U;
		x->t[2] = r.now;
		do_delete(test, &r, rw);
		if (d[0]) {
			/* a folder with it: not removed, all the rest goes on */
			struct file *f = calloc(1, sizeof(*f));

			KUNIT_ASSERT_NOT_NULL(test, f);
			name_row(f, 0x600, d + 1, 2);
			KUNIT_ASSERT_EQ(test, set_attr(r.s, f, 0x1, NOW), 0);
			free(f);
			KUNIT_ASSERT_EQ(test, ws_commit(r.s), 0);
			tree_put(&r.t);
			scan(test, r.s->ov, &r.t);
			x = tree_find(&r.t, d);
			KUNIT_EXPECT_TRUE(test, x && x->attr & 1);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, d, NULL, 0, 0),
					-EPERM);
			untouched_since(test, r.s);
			do_create(test, &r, ro, 10);
			do_delete(test, &r, ro);
			do_move(test, &r, d, moved);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, moved, NULL, 0, 0),
					-EPERM);
		}
		run_stop(test, &r);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The attribute row of the reparse point of file or folder @path */
static void reparse_of(struct kunit *test, struct ws *s, const char *path,
		       bool dir, struct attr_find *a, struct file *ref)
{
	struct file *f = calloc(2, sizeof(*f));
	struct refs_volume *vol;

	KUNIT_ASSERT_NOT_NULL(test, f);
	if (dir)
		folder_rows(test, s, path, ref, &f[0]);
	else
		rows_of(test, s, path, &f[0], &f[1]);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	attr_of(test, vol, &f[0], 0xC0, a);
	refs_volume_close(vol);
	free(f);
}

/*
 * Links, junctions and a tag nobody knows are ordinary objects (F-V1X-056).
 * On the volumes of Windows that have them.
 */
static void w1x_ns_reparse(struct kunit *test)
{
	static const char * const file[] = { "/links/file-rel", "/links/file-abs" };
	static const char * const dir[] = { "/links/dir-rel", "/links/junction-sizes" };
	struct attr_find *a = calloc(2, sizeof(*a));
	struct file *ref = calloc(3, sizeof(*ref));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, vols_n = 0;

	KUNIT_ASSERT_TRUE(test, a && ref);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct run r;

		run_start(test, &r, v[i].dev);
		if (!tree_find(&r.t, file[0])) {
			run_stop(test, &r);
			continue;
		}
		vols_n++;
		/* the second link gets a tag of nobody, wherever it is stored */
		rows_of(test, r.s, file[1], &ref[0], &ref[1]);
		for (k = 0; k + 4 <= ref[0].len; k++)
			if (refs_le32(ref[0].rec + k) == 0xA000000C)
				refs_put_le32(ref[0].rec + k, 0xABCD);
		refs_put_le32(ref[0].rec + SI + 0x60, 0xABCD);
		KUNIT_ASSERT_EQ(test, row_do(r.s, ref[0].dir, ref[0].key, ref[0].klen,
					     ref[0].rec, ref[0].len, true,
					     ref[0].flags), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(r.s), 0);
		tree_find(&r.t, file[1])->tag = 0xABCD;
		for (k = 0; k < 2; k++) {
			reparse_of(test, r.s, file[k], false, &a[0], NULL);
			do_move(test, &r, file[k], "/links/ns link");
			run_commit(test, &r);
			reparse_of(test, r.s, "/links/ns link", false, &a[1], NULL);
			rows_of(test, r.s, "/links/ns link", &ref[0], &ref[1]);
			id_names(test, &ref[1], "/links/ns link");
			KUNIT_EXPECT_EQ(test, a[0].len, a[1].len);
			KUNIT_EXPECT_EQ(test, memcmp(a[0].val, a[1].val, a[0].len), 0);
			/* a file over the link, and the link over a file */
			do_create(test, &r, "/links/ns file", 5000);
			if (k) {
				do_move(test, &r, "/links/ns file", "/links/ns link");
			} else {
				do_move(test, &r, "/links/ns link", "/links/ns file");
				run_commit(test, &r);
				do_delete(test, &r, "/links/ns file");
			}
			run_commit(test, &r);
		}
		for (k = 0; k < 2; k++) {
			reparse_of(test, r.s, dir[k], true, &a[0], &ref[0]);
			folder_rows(test, r.s, dir[k], &ref[0], &ref[1]);
			KUNIT_EXPECT_EQ(test, refs_le32(ref[0].rec + 0x44),
					tree_find(&r.t, dir[k])->tag);
			do_move(test, &r, dir[k], "/links/ns folder link");
			run_commit(test, &r);
			folder_is(test, &r, "/links/ns folder link", &ref[0], &ref[1]);
			do_move(test, &r, "/links/ns folder link",
				"/ns folder link");
			run_commit(test, &r);
			folder_is(test, &r, "/ns folder link", &ref[0], &ref[1]);
			reparse_of(test, r.s, "/ns folder link", true, &a[1], &ref[2]);
			KUNIT_EXPECT_EQ(test, a[0].len, a[1].len);
			KUNIT_EXPECT_EQ(test, memcmp(a[0].val, a[1].val, a[0].len), 0);
			do_rmdir(test, &r, "/ns folder link");
			run_commit(test, &r);
		}
		run_stop(test, &r);
	}
	printf("        # %u volumes with links\n", vols_n);
	free(a);
	free(ref);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * Times and attributes of links and tagged folders (F-V1X-056): as for any
 * object, the tag stays in its three places and 0x400 cannot be taken away.
 * One whose bit and 0xC0 attribute do not agree is damaged. On the volumes of
 * Windows that have them.
 */
static void w1x_setinfo_reparse(struct kunit *test)
{
	static const u64 t[3] = { NOW - 30, NOW - 20, NOW - 10 };
	static const struct { const char *path; bool dir; } what[] = {
		{ "/links/dir-rel", true }, { "/links/junction-sizes", true },
		{ "/links/file-rel", false }, { "/links/file-abs", false },
	};
	struct file *f = calloc(4, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, n = 0;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct run r;

		run_start(test, &r, v[i].dev);
		for (k = 0; k < ARRAY_SIZE(what); k++) {
			const char *path = what[k].path;
			bool dir = what[k].dir;
			struct file *was = &f[0], *own = &f[1], *is = &f[2], *isown = &f[3];
			struct ent *x = tree_find(&r.t, path);
			u32 attr;

			if (!x)
				continue;
			if (dir)
				folder_rows(test, r.s, path, was, own);
			else
				rows_of(test, r.s, path, was, own);
			KUNIT_EXPECT_EQ(test, set_times(r.s, was, t, NOW + 1), 0);
			KUNIT_EXPECT_EQ(test, set_attr(r.s, was, 0x3, NOW + 2), 0);
			x->t[0] = t[0];
			x->t[1] = t[1];
			x->t[2] = NOW + 2;
			x->t[3] = t[2];
			x->attr = (x->attr & ~0x23123U) | 3;
			run_commit(test, &r);
			if (dir)
				folder_rows(test, r.s, path, is, isown);
			else
				rows_of(test, r.s, path, is, isown);
			attr = refs_le32((dir ? own : was)->rec + SI + SI_ATTR);
			KUNIT_EXPECT_TRUE(test, attr & 0x400);
			si_want((dir ? own : was)->rec, t, NOW + 2, (attr & ~0x23123U) | 3);
			KUNIT_EXPECT_EQ(test, isown->len, own->len);
			KUNIT_EXPECT_TRUE(test, !memcmp(isown->rec, own->rec, own->len));
			if (dir) {
				refs_put_le64(was->rec + REF_TIMES, t[0]);
				refs_put_le64(was->rec + REF_TIMES + 8, t[1]);
				refs_put_le64(was->rec + REF_TIMES + 0x10, NOW + 2);
				refs_put_le64(was->rec + REF_TIMES + 0x18, t[2]);
				refs_put_le32(was->rec + REF_ATTR,
					      (refs_le32(was->rec + REF_ATTR) &
					       ~0x23023U) | 3);
				KUNIT_EXPECT_NE(test, refs_le32(was->rec + 0x44), 0);
			}
			KUNIT_EXPECT_EQ(test, is->len, was->len);
			KUNIT_EXPECT_EQ(test, is->flags, was->flags);
			KUNIT_EXPECT_TRUE(test, !memcmp(is->rec, was->rec, was->len));
			n++;
			/* the bit without the attribute, or the other way round */
			if (dir)
				continue;
			refs_put_le32(is->rec + SI + SI_ATTR, 0x20);
			KUNIT_ASSERT_EQ(test, row_do(r.s, is->dir, is->key, is->klen,
						     is->rec, is->len, true, is->flags), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(r.s), 0);
			KUNIT_EXPECT_EQ(test, set_times(r.s, was, t, NOW + 3),
					-REFS_EFSCORRUPTED);
			untouched_since(test, r.s);
			KUNIT_ASSERT_EQ(test, row_do(r.s, was->dir, was->key, was->klen,
						     was->rec, was->len, true,
						     was->flags), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(r.s), 0);
		}
		run_stop(test, &r);
	}
	printf("        # %u objects\n", n);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The folder @dir gets the counter @to, in its record only */
static void counter_set(struct kunit *test, struct ws *s, u64 dir, u64 to)
{
	struct file *f = calloc(2, sizeof(*f));
	struct refs_volume *vol;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	own_key(&f[0], dir);
	row_now(test, vol, dir, &f[0], &f[1]);
	refs_volume_close(vol);
	refs_put_le64(f[1].rec + SI + 0x68, to);
	KUNIT_ASSERT_EQ(test, row_do(s, dir, f[1].key, f[1].klen, f[1].rec, f[1].len,
				     true, f[1].flags), 0);
	free(f);
}

/* What the record of @dir and, on 1.2, the object table have as its counter */
static void counter_is(struct kunit *test, struct ws *s, u64 dir, u64 want)
{
	struct file *f = calloc(2, sizeof(*f));
	struct refs_volume *vol;
	u8 val[64];
	u32 len;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	own_key(&f[0], dir);
	row_now(test, vol, dir, &f[0], &f[1]);
	refs_volume_close(vol);
	KUNIT_EXPECT_EQ(test, refs_le64(f[1].rec + SI + 0x68), want);
	KUNIT_ASSERT_EQ(test, refs_wobj_get(s->w.tx, dir, val, sizeof(val), &len,
					    NULL), 0);
	if (len >= 0x30)
		KUNIT_EXPECT_EQ(test, refs_le64(val + 0x28), want);
	free(f);
}

/*
 * A counter at or below a number in use (F-V1X-062, D): the next number above
 * all 0x20 rows of the folder's own files, those that moved away among them;
 * files that moved in have another folder's ID and do not count.
 */
static void w1x_create_counter(struct kunit *test)
{
	static const u64 low[] = { 0, 1, 2 };
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		struct file *f = calloc(1, sizeof(*f));
		struct refs_wns_new nw;
		struct look l;
		struct run r;
		u64 dir, top;

		KUNIT_ASSERT_NOT_NULL(test, f);
		run_start(test, &r, v[i].dev);
		if (r.small)
			r.s->w.al1->keep = 0;
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/low"), 0);
		do_create(test, &r, "/low/one", 0);
		do_create(test, &r, "/low/two", 0);
		do_create(test, &r, "/low/three", 0);
		/* the highest number goes to another folder: its row stays */
		do_move(test, &r, "/low/three", "/three");
		/* a high number of another folder comes in */
		for (k = 0; k < 6; k++) {
			char name[16];

			snprintf(name, sizeof(name), "/far%u", k);
			do_create(test, &r, name, 0);
		}
		do_move(test, &r, "/far5", "/low/far");
		run_commit(test, &r);
		dir = dir_of(test, r.s, "/low");
		counter_is(test, r.s, dir, 4);
		for (k = 0, top = 4; k < ARRAY_SIZE(low); k++, top++) {
			char name[8] = "next0";

			counter_set(test, r.s, dir, low[k]);
			name[4] += k;
			new_name(f, dir, name, 0);
			KUNIT_ASSERT_EQ(test, create_at(r.s, f, NOW, &nw), 0);
			KUNIT_EXPECT_EQ(test, nw.number, top);
			counter_is(test, r.s, dir, top + 1);
			look_at(test, r.s->ov, &l);
			KUNIT_EXPECT_STREQ(test, l.c.first, "");
			free(l.text);
		}
		/* a counter that is only high is the volume's own */
		counter_set(test, r.s, dir, 100);
		new_name(f, dir, "last", 0);
		KUNIT_ASSERT_EQ(test, create_at(r.s, f, NOW, &nw), 0);
		KUNIT_EXPECT_EQ(test, nw.number, 100);
		counter_is(test, r.s, dir, 101);
		/* many, and gone again: the last number is in the leaf before at times */
		for (k = 0; k < 300; k++) {
			char name[16];

			if (k % 20 < 3)
				counter_set(test, r.s, dir, k % 20);
			snprintf(name, sizeof(name), "many %03u", k * 37 % 300);
			new_name(f, dir, name, 0);
			KUNIT_ASSERT_EQ(test, create_at(r.s, f, NOW, &nw), 0);
			KUNIT_EXPECT_EQ(test, nw.number, 101 + k);
		}
		counter_is(test, r.s, dir, 401);
		while (k--) {
			char name[16];

			snprintf(name, sizeof(name), "many %03u", k * 37 % 300);
			name_row(f, dir, name, 1);
			KUNIT_ASSERT_EQ(test, delete_at(r.s, f, NOW), 0);
			counter_set(test, r.s, dir, 1);
			new_name(f, dir, "again", 0);
			KUNIT_ASSERT_EQ(test, create_at(r.s, f, NOW, &nw), 0);
			KUNIT_EXPECT_EQ(test, nw.number, 101 + k);
			KUNIT_ASSERT_EQ(test, delete_at(r.s, f, NOW), 0);
		}
		look_at(test, r.s->ov, &l);
		KUNIT_EXPECT_STREQ(test, l.c.first, "");
		free(l.text);
		/* no number is left */
		counter_set(test, r.s, dir, U64_MAX);
		new_name(f, dir, "none", 0);
		KUNIT_EXPECT_EQ(test, create_at(r.s, f, NOW, &nw), -REFS_EFSCORRUPTED);
		tree_put(&r.t);
		ws_free(r.s);
		free(r.s);
		free(f);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * Two descriptors with one hash (F-V1X-054 (c), D for this part): the bytes
 * decide, a new one gets the next index of that hash, and the record of the
 * file or folder names it. The other one differs in the two numbers of its
 * owner, which the hash takes one after the other
 */
static void w1x_sd_twin(struct kunit *test)
{
	struct file *f = calloc(1, sizeof(*f)), *own = calloc(1, sizeof(*own));
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, f && own);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		u8 key[16], val[512], want[2][400], twin[2][400];
		u32 vl, len[2], hash[2];
		struct refs_volume *vol;
		struct look before, l;
		const u8 *group;
		struct run r;
		struct sds sd;
		u64 dir;

		run_start(test, &r, v[i].dev);
		if (r.small)
			r.s->w.al1->keep = 0;
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/twins"), 0);
		run_commit(test, &r);
		dir = dir_of(test, r.s, "/twins");
		vl = refs_wsd_row(root_sd, sizeof(root_sd), 0xC1C574ACU, 1, key, val,
				  sizeof(val));
		KUNIT_ASSERT_EQ(test, row_edit(r.s, 0x530, key, 16, val, vl), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
		own_key(f, dir);
		row_now(test, vol, dir, f, own);
		refs_volume_close(vol);
		sec_put(test, r.s, own, 1ULL << 32 | 0xC1C574ACU);
		KUNIT_ASSERT_EQ(test, refs_wsd_group(root_sd, sizeof(root_sd), &group), 0);
		for (k = 0; k < 2; k++) {
			u32 o, h = 0, h2, w;

			KUNIT_ASSERT_EQ(test, refs_wsd_inherit(root_sd, sizeof(root_sd), k,
							       refs_wsd_sid_admins, group,
							       want[k], sizeof(want[k]),
							       &len[k]), 0);
			hash[k] = refs_wsd_hash(want[k], len[k]);
			memcpy(twin[k], want[k], len[k]);
			o = refs_le32(want[k] + 4) + 8;	/* owner, first number */
			KUNIT_ASSERT_EQ(test, refs_le32(want[k] + o), 32);
			for (w = 0; w < o; w += 4)
				h = (h << 3 | h >> 29) + refs_le32(want[k] + w);
			h2 = (h << 3 | h >> 29) + 33;
			h = h2 - 1;
			refs_put_le32(twin[k] + o, 33);
			refs_put_le32(twin[k] + o + 4,
				      refs_le32(want[k] + o + 4) +
				      (h << 3 | h >> 29) - (h2 << 3 | h2 >> 29));
			KUNIT_ASSERT_EQ(test, refs_wsd_hash(twin[k], len[k]), hash[k]);
			vl = refs_wsd_row(twin[k], len[k], hash[k], 1, key, val,
					  sizeof(val));
			KUNIT_ASSERT_EQ(test, row_edit(r.s, 0x530, key, 16, val, vl), 0);
		}
		run_commit(test, &r);
		look_at(test, r.s->ov, &before);
		do_create(test, &r, "/twins/file one", 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/twins/sub one"), 0);
		run_commit(test, &r);
		/* the second of a kind copies it from the first; a table of its own */
		do_create(test, &r, "/twins/file two", 0);
		do_delete(test, &r, "/twins/file one");
		run_commit(test, &r);
		do_delete(test, &r, "/twins/file two");
		run_commit(test, &r);
		do_create(test, &r, "/twins/file three", 0);
		run_commit(test, &r);
		KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
		sds_get(test, vol, &sd);
		for (k = 0; k < 2; k++) {
			int at = sds_find(&sd, hash[k]);

			KUNIT_ASSERT_TRUE(test, at >= 0 && (u32)at + 1 < sd.n);
			KUNIT_EXPECT_EQ(test, sd.hash[at + 1], hash[k]);
			KUNIT_EXPECT_TRUE(test, (u32)at + 2 == sd.n ||
					  sd.hash[at + 2] != hash[k]);
			KUNIT_EXPECT_TRUE(test, !memcmp(sd.sd[at], twin[k], len[k]));
			KUNIT_EXPECT_EQ(test, sd.len[at + 1], len[k]);
			KUNIT_EXPECT_TRUE(test, !memcmp(sd.sd[at + 1], want[k], len[k]));
		}
		sds_put(&sd);
		new_name(f, dir, "file three", 0);
		row_now(test, vol, dir, f, own);
		KUNIT_EXPECT_EQ(test, sec_of(own), 2ULL << 32 | hash[0]);
		refs_volume_close(vol);
		own_key(f, dir_of(test, r.s, "/twins/sub one"));
		KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
		row_now(test, vol, f->dir, f, own);
		KUNIT_EXPECT_EQ(test, sec_of(own), 2ULL << 32 | hash[1]);
		refs_volume_close(vol);
		look_at(test, r.s->ov, &l);
		KUNIT_EXPECT_STREQ(test, l.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, l.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, l.c.errors, 0);
		free(l.text);
		free(before.text);
		run_stop(test, &r);
	}
	free(own);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- mkdir (T063) ---- */

/* An empty folder of F-V1X-051: the end of its root page, zeros left out */
static const u8 new_own[] = {
	0x38, 0, 0, 0, 0x28, 0, 0x20, 0xe0, 1, 0, 0, 0, 6, 0, 0, 0,
	6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
	3, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0x70, 0, 0, 0,
	0xbc, 8, 0, 0, 0, 2, 0, 0, 0x2c, 9, 0, 0, 1, 0, 0, 0,
	0x30, 9, 0, 0, 0, 0, 0, 0, 0x50, 0, 0, 0, 0x10, 0, 0x10, 0,
	0, 0, 0x10, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	4, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0, 4, 0, 0, 0,
	0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0,
	1, 0, 0, 0, 0, 0, 0, 0, 0x38, 0, 0, 0, 8, 0, 0, 0,
	1,
};

/* The rows and the page of the new, empty folder @path with ID @id */
static void mkdir_is(struct kunit *test, struct run *r, const char *path, u64 id)
{
	bool v12 = refs_wver_key(r->s->w.tx->pc->v) == REFS_WVER_12;
	struct file *ref = calloc(2, sizeof(*ref)), *own = ref + 1;
	u8 *pg = calloc(1, 0x4000), *want = calloc(1, 0x968), obj[64];
	const char *n = strrchr(path, '/') + 1;
	struct refs_wrec_new in = { .holder = id };
	u8 name[512], rec[REFS_WREC_MAX];
	u64 lcn;
	u32 i, len, sums;

	KUNIT_ASSERT_TRUE(test, ref && pg && want);
	folder_rows(test, r->s, path, ref, own);
	KUNIT_EXPECT_EQ(test, refs_le64(ref->rec), id);
	KUNIT_ASSERT_EQ(test, ref->len, 72);
	KUNIT_EXPECT_EQ(test, ref->flags, 0);
	KUNIT_EXPECT_EQ(test, refs_le64(ref->rec + 8), 0ULL);
	for (i = 0; i < 4; i++)
		KUNIT_EXPECT_EQ(test, refs_le64(ref->rec + REF_TIMES + 8 * i), r->now);
	sums = refs_le32(ref->rec + REF_ATTR) & ATTR_INTEG;
	for (i = 0x30; i < 72; i++)
		KUNIT_EXPECT_EQ(test, ref->rec[i], i == 0x43 ? 0x10 :
				i == 0x41 && sums ? 0x80 : 0);
	in.parent_attr = sums;
	/* its record is the template, with a descriptor the volume has */
	for (i = 0; n[i]; i++)
		refs_put_le16(name + 2 * i, (u8)n[i]);
	in.parent = ref->dir;
	in.name = name;
	in.name_units = (u16)i;
	in.time = r->now;
	in.sd_hash = refs_le32(own->rec + SI + 0x38);
	in.sd_index = 1;
	KUNIT_ASSERT_EQ(test, refs_w1x_rec_dir(r->s->w.tx->pc->v, &in, rec,
					       sizeof(rec), &len), 0);
	KUNIT_EXPECT_EQ(test, own->flags, 8);
	KUNIT_ASSERT_EQ(test, own->len, len);
	journal_words(test, r->s, rec, own->rec);
	KUNIT_EXPECT_EQ(test, memcmp(own->rec, rec, len), 0);
	/* its row in the object table, and in the parent-child table */
	KUNIT_EXPECT_EQ(test, obj_now(test, r->s, id, obj), v12 ? 48 : 24);
	if (v12) {
		KUNIT_EXPECT_EQ(test, refs_le64(obj + 0x18), 0ULL);
		KUNIT_EXPECT_EQ(test, refs_le32(obj + 0x20), 8U);
		KUNIT_EXPECT_EQ(test, refs_le32(obj + 0x24), 8U);
		KUNIT_EXPECT_EQ(test, refs_le64(obj + 0x28), 1ULL);
	}
	KUNIT_EXPECT_EQ(test, pc_row(test, r->s, ref->dir, id), v12);
	/* one page, the first block of a cluster of its own */
	lcn = refs_le64(obj);
	KUNIT_EXPECT_EQ(test, lcn % 4, 0ULL);
	KUNIT_ASSERT_EQ(test, refs_dev_read(r->s->ov, lcn * 0x4000, pg, 0x4000), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(pg + 0x18), id);
	KUNIT_EXPECT_EQ(test, refs_le32(pg + 0x30), 0xE8U);
	KUNIT_EXPECT_EQ(test, refs_le32(pg + 0x34), 0x10028U);
	KUNIT_EXPECT_EQ(test, refs_le32(pg + 0x38), 0U);
	KUNIT_EXPECT_EQ(test, refs_le32(pg + 0x3C), 0x130U);
	KUNIT_EXPECT_EQ(test, refs_le32(pg + 0x40), 0x130U);
	KUNIT_EXPECT_EQ(test, refs_le32(pg + 0x44), sums ? 0x20002U : 2U);
	for (i = 0x48; i < 0x118; i++)
		KUNIT_EXPECT_EQ(test, pg[i], i == 0x50);	/* its rows */
	memcpy(want, new_own, sizeof(new_own));
	refs_put_le64(want + 0x68, lcn);
	want[0x964] = 0x20;
	KUNIT_EXPECT_EQ(test, memcmp(pg + 0x3698, want, 0x968), 0);
	free(ref);
	free(pg);
	free(want);
}

/*
 * The clusters the table of folder @dir has on disk. Windows leaves some with
 * one page in them; pages we move share theirs, so a large folder can need
 * fewer after a change
 */
static u64 dir_clusters(struct kunit *test, struct ws *s, u64 dir)
{
	struct refs_volume *vol;
	struct refs_object o;
	struct refs_w1x_own own;
	struct refs_page *pg;
	u64 n;

	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc, &vol->cmap, &o.root, dir,
					     REFS_PAGE_ROOT, &pg), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_decode(&own, pg->data + 0x3698, 0x968,
						  vol->pc.v->v1x_blocks, false), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_open(&own, &vol->pc, dir, false), 0);
	n = own.n;
	refs_w1x_own_release(&own);
	refs_page_put(pg);
	refs_volume_close(vol);
	return n;
}

/*
 * Names Windows cannot open are refused by every call that makes a name, with
 * nothing changed (FR-010 of the writer: create, mkdir, both forms of a rename
 * of a file and of a folder, a move)
 */
static void w1x_ns_names(struct kunit *test)
{
	static const char *const bad[] = {
		"a<b", "a>b", "a:b", "a\"b", "a|b", "a?b", "a*b", "a\\b", "a\tb",
		"\x1F", "dot.", "space ", "con", "CON.txt", "Nul", "aux.a.b", "prn",
		"com1", "LPT9.x",
	};
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], dir[300], file[320], in[320], up[400], down[400];
		struct run r;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		snprintf(dir, sizeof(dir), "%s/ns names", d);
		snprintf(in, sizeof(in), "%s/in", dir);
		snprintf(file, sizeof(file), "%s/file", dir);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, dir), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, in), 0);
		do_create(test, &r, file, 0);
		run_commit(test, &r);
		for (k = 0; k < ARRAY_SIZE(bad); k++) {
			snprintf(up, sizeof(up), "%s/%s", dir, bad[k]);
			snprintf(down, sizeof(down), "%s/%s", in, bad[k]);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_CREATE, up, NULL, 0, 0),
					-EINVAL);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_MKDIR, up, NULL, 0, 0),
					-EINVAL);
			KUNIT_EXPECT_EQ(test, core_move(test, r.s, file, up, NOW),
					-EINVAL);
			KUNIT_EXPECT_EQ(test, core_move(test, r.s, file, down, NOW),
					-EINVAL);
			KUNIT_EXPECT_EQ(test, core_move(test, r.s, in, up, NOW),
					-EINVAL);
			untouched_since(test, r.s);
		}
		/* close to them, and allowed */
		snprintf(up, sizeof(up), "%s/com0", dir);
		KUNIT_EXPECT_EQ(test, do_mkdir(&r, up), 0);
		snprintf(up, sizeof(up), "%s/console", dir);
		KUNIT_EXPECT_EQ(test, do_mkdir(&r, up), 0);
		snprintf(up, sizeof(up), "%s/.con", dir);
		KUNIT_EXPECT_EQ(test, do_mkdir(&r, up), 0);
		run_commit(test, &r);
		run_stop(test, &r);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static void w1x_ns_mkdir(struct kunit *test)
{
	struct file *t = calloc(2, sizeof(*t));
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	KUNIT_ASSERT_NOT_NULL(test, t);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], a[300], b[400], c[700], big[500], far[600];
		u64 id, id2, free0, high = 0x700, counter;
		struct refs_wns_ctx ctx;
		struct run r;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		for (k = 0; k < r.t.n; k++)
			if (r.t.e[k].dir && r.t.e[k].id.dir > high)
				high = r.t.e[k].id.dir;
		snprintf(a, sizeof(a), "%s/ns new folder", d);
		snprintf(b, sizeof(b), "%s/x", a);
		counter = dir_of(test, r.s, d);
		own_key(&t[0], counter);
		run_commit(test, &r);
		run_commit(test, &r);
		free0 = refs_w1x_free_pages(r.s->w.al1) + dir_clusters(test, r.s, counter);

		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		id = dir_of(test, r.s, a);
		KUNIT_EXPECT_GT(test, id, high);
		run_commit(test, &r);
		mkdir_is(test, &r, a, id);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
		run_commit(test, &r);
		id2 = dir_of(test, r.s, b);
		KUNIT_EXPECT_EQ(test, id2, id + 1);
		mkdir_is(test, &r, b, id2);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(r.s->w.al1) +
				dir_clusters(test, r.s, counter), free0 - 2);

		/* the name is there, in another case, and as a file's */
		snprintf(c, sizeof(c), "%s/X", a);
		KUNIT_EXPECT_EQ(test, do_mkdir(&r, a), -EEXIST);
		KUNIT_EXPECT_EQ(test, do_mkdir(&r, c), -EEXIST);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_CREATE, c, NULL, 0, 0), -EEXIST);
		new_name(&t[1], counter, "ns ", 0x00FF);
		refs_wsess_ctx(&r.s->w, &ctx);
		if (refs_wver_key(r.s->w.tx->pc->v) == REFS_WVER_12)
			KUNIT_EXPECT_EQ(test, refs_wns_mkdir(r.s->w.tx, &ctx,
							     &r.s->w.ids, counter,
							     NAME(&t[1]), UNITS(&t[1]),
							     NOW, &id2), -EINVAL);
		/* the longest name whose row fits the record */
		k = (u32)snprintf(big, sizeof(big), "%s/", d);
		memset(big + k, 'n', 135);
		big[k + 135] = 0;
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, big), 0);
		run_commit(test, &r);
		mkdir_is(test, &r, big, dir_of(test, r.s, big));

		/* filled and emptied, moved, renamed and gone */
		for (k = 0; k < 40; k++) {
			snprintf(c, sizeof(c), "%s/f%02u", b, k);
			do_create(test, &r, c, k % 4 ? 0 : 1000 * k);
		}
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, b, NULL, 0, 0), -ENOTEMPTY);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, a, NULL, 0, 0), -ENOTEMPTY);
		KUNIT_EXPECT_EQ(test, core_move(test, r.s, a, b, NOW), -EINVAL);
		snprintf(far, sizeof(far), "%s/%s", big, "x");
		do_move(test, &r, b, far);
		run_commit(test, &r);
		do_rmdir(test, &r, a);
		for (k = 0; k < 40; k++) {
			snprintf(c, sizeof(c), "%s/f%02u", far, k);
			do_delete(test, &r, c);
		}
		do_rmdir(test, &r, far);
		do_rmdir(test, &r, big);
		run_commit(test, &r);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(r.s->w.al1) +
				dir_clusters(test, r.s, counter), free0);

		/* made and gone in one transaction; no ID twice */
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		KUNIT_EXPECT_GT(test, dir_of(test, r.s, a), id + 2);
		id = dir_of(test, r.s, a);
		do_rmdir(test, &r, a);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		KUNIT_EXPECT_EQ(test, dir_of(test, r.s, a), id + 1);
		run_commit(test, &r);
		do_rmdir(test, &r, a);
		run_commit(test, &r);
		printf("        # %s: %u operations in \"%s\"\n", v[i].name, r.ops, d);
		run_stop(test, &r);
	}
	free(t);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- moves of files (T065, T119 to T122; F-V1X-053) ---- */

struct id_count {
	u32 names;
	u32 fwds;
};

static int id_count_cb(void *ctx, const struct refs_row *row)
{
	struct id_count *c = ctx;

	if (refs_le16(row->key) != 0x20)
		return 0;
	if (refs_le64(row->val))
		c->fwds++;
	else
		c->names++;
	return 0;
}

/* Folder @path has @names 0x20 rows of files in it and @fwds that lead away */
static void ids_are(struct kunit *test, struct run *r, const char *path,
		    u32 names, u32 fwds)
{
	u64 dir = dir_of(test, r->s, path);
	struct refs_tree t = { .table_id = dir };
	struct id_count c = {};
	struct refs_volume *vol;
	struct refs_object o;

	KUNIT_ASSERT_EQ(test, refs_volume_open(r->s->ov, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &o.root;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, id_count_cb, &c, NULL), 0);
	KUNIT_EXPECT_EQ(test, c.names, names);
	KUNIT_EXPECT_EQ(test, c.fwds, fwds);
	refs_volume_close(vol);
}

/* The rows of file @path, whose first folder is @home and number @number */
static void moved_is(struct kunit *test, struct run *r, const char *path,
		     const char *home, u64 number)
{
	u64 first = dir_of(test, r->s, home);
	struct file *a = calloc(4, sizeof(*a));
	struct refs_volume *vol;

	KUNIT_ASSERT_NOT_NULL(test, a);
	/* finds the 0x20 row under the first folder and number of the record */
	rows_of(test, r->s, path, &a[0], &a[1]);
	id_names(test, &a[1], path);
	KUNIT_EXPECT_EQ(test, a[0].flags, 0);
	KUNIT_EXPECT_EQ(test, refs_le64(a[0].rec + SI + 0x28), first);
	KUNIT_EXPECT_EQ(test, refs_le64(a[0].rec + SI + 0x30), number);
	if (first != a[0].dir) {
		KUNIT_ASSERT_EQ(test, refs_volume_open(r->s->ov, NULL, &vol), 0);
		row_now(test, vol, first, &a[1], &a[2]);
		refs_volume_close(vol);
		KUNIT_EXPECT_EQ(test, a[2].flags, 0);
		KUNIT_ASSERT_EQ(test, a[2].len, 24);
		KUNIT_EXPECT_EQ(test, refs_le64(a[2].rec), 1ULL);
		KUNIT_EXPECT_EQ(test, refs_le64(a[2].rec + 8), a[0].dir);
		KUNIT_EXPECT_EQ(test, refs_le64(a[2].rec + 16), 0ULL);
	}
	free(a);
}

#define PATHS	20

/* The rows of folder @path's own record: in it, or two in a page (FR-018) */
static void record_is(struct kunit *test, struct run *r, const char *path,
		      u32 level)
{
	static const u8 root[] = {
		0xA8, 0, 0, 0, 0x28, 0, 1, 0, 1, 0, 0, 0, 0x10, 1, 0, 0,
		0x10, 1, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 };
	static const u8 head[] = {
		0x20, 0, 0, 0, 0x48, 0, 0, 0, 0x2C, 2, 0, 0, 1, 3, 0, 0,
		0x74, 2, 0, 0, 1, 0, 0, 0, 0x78, 2, 0, 0, 0, 0, 0, 0,
		0x28, 0, 0, 0, 0x10, 0, 0, 0, 2, 0, 0x10, 0, 0x18, 0, 0, 0 };
	struct file *ref = calloc(2, sizeof(*ref)), *own = ref + 1;

	KUNIT_ASSERT_NOT_NULL(test, ref);
	folder_rows(test, r->s, path, ref, own);
	KUNIT_EXPECT_EQ(test, own->len, 1040);
	KUNIT_EXPECT_EQ(test, refs_le64(own->rec + 0x18), level);
	KUNIT_EXPECT_EQ(test, refs_le64(own->rec + 0x20), level ? 2 : 0);
	KUNIT_EXPECT_EQ(test, own->rec[0xA8 + 0x0C], level);
	KUNIT_EXPECT_EQ(test, own->rec[0xA8 + 0x0D], level ? 3 : 2);
	KUNIT_EXPECT_EQ(test, refs_le32(own->rec + 0xA8 + 0x14), level ? 1 : 2);
	/* as Windows left the one it was seen to write (F-V1X-045 (c)) */
	if (level) {
		KUNIT_EXPECT_EQ(test, memcmp(own->rec, root, sizeof(root)), 0);
		KUNIT_EXPECT_EQ(test, memcmp(own->rec + 0xA8, head, sizeof(head)), 0);
	}
	free(ref);
}

/*
 * Folders whose name does not fit their record: made, renamed and moved, with
 * a file in them, to short names and back, and removed (T070)
 */
static void w1x_ns_long(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], a[600], b[600], c[600], f[700], g[300];
		struct run r;
		u64 free0;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		k = (u32)snprintf(a, sizeof(a), "%s/", d);
		memset(a + k, 'a', 136);
		a[k + 136] = 0;
		snprintf(b, sizeof(b), "%s/", d);
		memset(b + k, 'b', 255);
		b[k + 255] = 0;
		snprintf(c, sizeof(c), "%s/short", d);
		run_commit(test, &r);
		run_commit(test, &r);
		free0 = refs_w1x_free_pages(r.s->w.al1);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		run_commit(test, &r);
		record_is(test, &r, a, 1);
		snprintf(f, sizeof(f), "%s/file", a);
		do_create(test, &r, f, 0);
		do_move(test, &r, a, b);
		run_commit(test, &r);
		record_is(test, &r, b, 1);
		snprintf(f, sizeof(f), "%s/file", b);
		KUNIT_EXPECT_NOT_NULL(test, tree_find(&r.t, f));
		do_delete(test, &r, f);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, f), 0);
		run_commit(test, &r);
		snprintf(g, sizeof(g), "%s/file", d);
		do_move(test, &r, f, c);
		run_commit(test, &r);
		do_move(test, &r, c, g);
		do_move(test, &r, g, c);
		do_move(test, &r, b, a);
		run_commit(test, &r);
		/* one that was short gets a page */
		record_is(test, &r, c, 0);
		do_rmdir(test, &r, a);
		do_move(test, &r, c, b);
		run_commit(test, &r);
		record_is(test, &r, b, 1);
		/* and keeps it */
		do_move(test, &r, b, c);
		run_commit(test, &r);
		record_is(test, &r, c, 1);
		if (d[0]) {
			do_move(test, &r, c, "/short");
			run_commit(test, &r);
			record_is(test, &r, "/short", 1);
			do_rmdir(test, &r, "/short");
		} else {
			do_rmdir(test, &r, c);
		}
		/* made and used in one transaction */
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
		snprintf(f, sizeof(f), "%s/file", b);
		do_create(test, &r, f, 0);
		do_delete(test, &r, f);
		do_rmdir(test, &r, b);
		run_commit(test, &r);
		run_commit(test, &r);
		KUNIT_EXPECT_TRUE(test, refs_w1x_free_pages(r.s->w.al1) + 2 >= free0);
		run_stop(test, &r);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static void w1x_ns_move(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		const struct ws_op shut = { .kind = WS_CLOSE, .via = 0 };
		struct ws_op op = { .kind = WS_HOLD, .via = 0 };
		char d[256], a[300], b[300], c[300], p[PATHS][340];
		struct run r;
		u64 free0;
		u32 k, data;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		/* the built volumes have no room for data beside the folders */
		data = !r.small;
		run_commit(test, &r);
		run_commit(test, &r);
		free0 = refs_w1x_free_pages(r.s->w.al1) +
			dir_clusters(test, r.s, dir_of(test, r.s, d));
		snprintf(a, sizeof(a), "%s/mv a", d);
		snprintf(b, sizeof(b), "%s/mv b", d);
		snprintf(c, sizeof(c), "%s/mv c", d);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, c), 0);
		for (k = 0; k < PATHS; k++)
			snprintf(p[k], sizeof(p[k]), "%s/f%u", k < 6 ? a : k < 12 ? b : c,
				 k);
		do_create(test, &r, p[0], 100000 * data);	/* a: number 1 */
		do_create(test, &r, p[6], 10 * data);		/* b: number 1 */
		do_create(test, &r, p[12], 10 * data);		/* c: number 1 */
		run_commit(test, &r);

		/* the first move; three files with one number in one folder */
		do_move(test, &r, p[0], p[7]);
		run_commit(test, &r);
		moved_is(test, &r, p[7], a, 1);
		ids_are(test, &r, a, 0, 1);
		ids_are(test, &r, b, 2, 0);
		do_move(test, &r, p[12], p[8]);
		run_commit(test, &r);
		moved_is(test, &r, p[8], c, 1);
		moved_is(test, &r, p[7], a, 1);
		ids_are(test, &r, b, 3, 0);
		/* a new file in the first folder takes no number again */
		do_create(test, &r, p[1], 10 * data);
		run_commit(test, &r);
		ids_are(test, &r, a, 1, 1);

		/* on, always one hop, and back with another name and the same */
		do_move(test, &r, p[7], p[13]);
		run_commit(test, &r);
		moved_is(test, &r, p[13], a, 1);
		ids_are(test, &r, b, 2, 0);
		ids_are(test, &r, c, 1, 1);
		do_move(test, &r, p[13], p[2]);
		run_commit(test, &r);
		moved_is(test, &r, p[2], a, 1);
		ids_are(test, &r, a, 2, 0);
		ids_are(test, &r, c, 0, 1);
		do_move(test, &r, p[2], p[7]);
		do_move(test, &r, p[7], p[2]);
		do_move(test, &r, p[2], p[7]);
		run_commit(test, &r);
		moved_is(test, &r, p[7], a, 1);

		/* another name where it is, another case, and new data */
		do_move(test, &r, p[7], p[9]);
		snprintf(p[7], sizeof(p[7]), "%s/F9", b);
		do_move(test, &r, p[9], p[7]);
		run_commit(test, &r);
		moved_is(test, &r, p[7], a, 1);
		op.path = p[7];
		KUNIT_ASSERT_EQ(test, ws_do(r.s, &op), 0);
		KUNIT_ASSERT_EQ(test, run_op(&r, WS_RENAME, p[7], p[14], 0, 0), 0);
		tree_move(&r.t, p[7], p[14], r.now);
		if (data)
			do_append(test, &r, p[14], 70000);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, ws_do(r.s, &shut), 0);
		moved_is(test, &r, p[14], a, 1);

		/* it replaces a plain file, here and from another folder */
		do_create(test, &r, p[15], 200000 * data);
		run_commit(test, &r);
		do_move(test, &r, p[14], p[15]);
		run_commit(test, &r);
		moved_is(test, &r, p[15], a, 1);
		ids_are(test, &r, c, 1, 1);
		do_create(test, &r, p[3], 5 * data);
		do_move(test, &r, p[15], p[3]);
		run_commit(test, &r);
		moved_is(test, &r, p[3], a, 1);
		ids_are(test, &r, a, 2, 0);
		ids_are(test, &r, c, 0, 1);

		/* a moved file is replaced: by a plain one, by another moved one */
		do_create(test, &r, p[10], 5 * data);
		run_commit(test, &r);
		op.path = p[8];
		KUNIT_ASSERT_EQ(test, ws_do(r.s, &op), 0);
		KUNIT_EXPECT_EQ(test, run_op(&r, WS_RENAME, p[3], p[8], 0, 0), -EBUSY);
		untouched_since(test, r.s);
		KUNIT_EXPECT_EQ(test, ws_do(r.s, &shut), 0);
		do_move(test, &r, p[10], p[8]);
		run_commit(test, &r);
		ids_are(test, &r, c, 0, 0);
		do_move(test, &r, p[8], p[16]);
		do_move(test, &r, p[3], p[11]);
		run_commit(test, &r);
		do_move(test, &r, p[11], p[16]);
		run_commit(test, &r);
		moved_is(test, &r, p[16], a, 1);
		ids_are(test, &r, a, 1, 1);
		ids_are(test, &r, b, 1, 0);
		ids_are(test, &r, c, 1, 0);

		/* deleted: the row in the first folder goes too */
		do_delete(test, &r, p[16]);
		run_commit(test, &r);
		ids_are(test, &r, a, 1, 0);
		ids_are(test, &r, c, 0, 0);
		do_delete(test, &r, p[1]);
		do_delete(test, &r, p[6]);
		do_rmdir(test, &r, a);
		do_rmdir(test, &r, b);
		do_rmdir(test, &r, c);
		run_commit(test, &r);
		run_commit(test, &r);
		KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(r.s->w.al1) +
				dir_clusters(test, r.s, dir_of(test, r.s, d)), free0);
		printf("        # %s: %u operations in \"%s\"\n", v[i].name, r.ops, d);
		run_stop(test, &r);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* Pages in the clusters of the record @f; 0xFF when a page holds the list */
static u32 own_pages(struct kunit *test, struct ws *s, const struct file *f)
{
	struct refs_w1x_own *o = calloc(1, sizeof(*o));
	u32 i, k, n = 0;

	KUNIT_ASSERT_NOT_NULL(test, o);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_decode(o, f->rec + 0x320, 0xF0,
						  s->w.tx->pc->v->v1x_blocks,
						  !f->rec[0x320 + 0x38 + 0x0C]), 0);
	for (i = 0; i < o->n; i++)
		for (k = 0; k < 4; k++)
			n += !!(o->rows[i].set & (1U << k));
	if (o->raw)
		n = 0xFF;
	refs_w1x_own_release(o);
	free(o);
	return n;
}

/*
 * Files of Windows whose record or stream table has pages: these stay as they
 * are (F-V1X-045 (a)), and the file reads the same in the other folder
 */
static void w1x_ns_move_pages(struct kunit *test)
{
	struct file *a = calloc(2, sizeof(*a));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, tried, moved = 0, leaf = 0, big = 0;

	KUNIT_ASSERT_NOT_NULL(test, a);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], from[700], to[300];
		struct run r;

		if (v[i].built)
			continue;
		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		snprintf(to, sizeof(to), "%s/mv pages", d);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, to), 0);
		run_commit(test, &r);
		snprintf(to, sizeof(to), "%s/mv pages/file", d);
		for (k = tried = 0; k < r.t.n && tried < 600; k++) {
			struct ent *x = &r.t.e[k];
			u32 pages, was;

			if (x->dir || x->tag || !ascii(x->path) ||
			    (x->attr & (ATTR_INTEG | 1)))
				continue;
			tried++;
			snprintf(from, sizeof(from), "/%s", x->path);
			rows_of(test, r.s, from, &a[0], &a[1]);
			pages = own_pages(test, r.s, &a[0]);
			if (!pages)
				continue;
			big += pages > 4;
			leaf += !!a[0].rec[0xA8 + 0x0C];
			do_move(test, &r, from, to);
			run_commit(test, &r);
			rows_of(test, r.s, to, &a[0], &a[1]);
			was = own_pages(test, r.s, &a[0]);
			KUNIT_EXPECT_EQ(test, was, pages);
			do_move(test, &r, to, from);
			run_commit(test, &r);
			do_move(test, &r, from, to);
			do_delete(test, &r, to);
			run_commit(test, &r);
			moved++;
			if (moved % 8 == 0)
				break;
		}
		run_stop(test, &r);
	}
	printf("        # %u files with pages, %u of them with record pages, ",
	       moved, leaf);
	printf("%u with more than a cluster\n", big);
	free(a);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The table IDs on the pages of a file's record and streams */
struct page_ids {
	u32 same;		/* the folder the file is in */
	u32 other;		/* another folder */
	u32 none;		/* not a folder's */
	u64 sum;		/* over their places and bytes */
	u16 flags;		/* of the file's name row */
};

static void page_ids(struct kunit *test, struct ws *s, const char *path,
		     struct page_ids *ids)
{
	struct file *a = calloc(2, sizeof(*a));
	struct refs_w1x_own *o = calloc(1, sizeof(*o));
	struct refs_volume *vol;
	u8 *pg = malloc(BS);
	u32 i, k, b;

	KUNIT_ASSERT_TRUE(test, a && o && pg);
	memset(ids, 0, sizeof(*ids));
	rows_of(test, s, path, &a[0], &a[1]);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_decode(o, a[0].rec + 0x320, 0xF0,
						  vol->vbr.v1x_blocks,
						  !a[0].rec[0x320 + 0x38 + 0x0C]), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_open(o, &vol->pc, a[0].dir, true), 0);
	for (i = 0; i < o->n; i++) {
		for (k = 0; k < 4; k++) {
			u64 id;

			if (!(o->rows[i].set & (1U << k)))
				continue;
			KUNIT_ASSERT_EQ(test, refs_dev_read(s->ov, (o->rows[i].start + k) * BS,
							    pg, BS), 0);
			id = refs_le64(pg + REFS_V1X_HDR_TABLE_OFF);
			if (id == a[0].dir)
				ids->same++;
			else if (id == 0x600 || id > 0x700)
				ids->other++;
			else
				ids->none++;
			ids->sum = ids->sum * 31 + o->rows[i].start + k;
			for (b = 0; b < BS; b += 8)
				ids->sum = ids->sum * 1000003 + refs_le64(pg + b);
		}
	}
	/* a row of flag 0x8 says that the file was never moved (F-V1X-053) */
	ids->flags = a[0].flags;
	KUNIT_EXPECT_TRUE(test, !ids->other || !ids->flags);
	KUNIT_EXPECT_EQ(test, ids->none, 0);
	refs_volume_close(vol);
	refs_w1x_own_release(o);
	free(o);
	free(a);
	free(pg);
}

#define OLD_VOLS	2

/* The builder's OLD_VOLS volumes with such a file, and those of wide_vols() */
static u32 old_vols(struct kunit *test, struct vol *v)
{
	u32 n;
	u64 bytes;
	u8 minor, *img;

	for (n = 0, minor = 1; minor <= OLD_VOLS; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_OLD_FOLDER, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &v[n].dev), 0);
		refs_free(img);
		v[n].built = true;
		snprintf(v[n++].name, sizeof(v->name), "old-folder-1.%u", minor);
	}
	return n + wide_vols_j(test, v + n);
}

/* New size of file @path */
static void do_trunc(struct kunit *test, struct run *r, const char *path, u64 size)
{
	struct ent *x = tree_find(&r->t, path);

	KUNIT_ASSERT_EQ(test, run_op(r, WS_TRUNC, path, NULL, size, 0), 0);
	x->t[1] = r->now;
	x->t[2] = r->now;
	x->size = size;
	x->data = true;
}

/*
 * Files whose pages say another folder, as Windows leaves them: read, changed,
 * renamed, moved, moved back and deleted. A move leaves the pages alone; one
 * that is written gets the folder the file is in then (F-V1X-045 (a))
 */
static void w1x_ns_old_pages(struct kunit *test)
{
	struct vol v[OLD_VOLS + MAX_VOLS];
	u32 nv, i, k, found = 0, mine = 0, wrote = 0, flagged = 0;

	refs_wver_test_old = true;
	nv = old_vols(test, v);
	for (i = 0; i < nv; i++) {
		struct page_ids was, is;
		char at[700], in[700], to[300], up[700];
		u32 old = 0, seen = 0;
		struct run r;

		run_start(test, &r, v[i].dev);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/old pages"), 0);
		run_commit(test, &r);
		snprintf(to, sizeof(to), "/old pages/file");
		for (k = 0; k < r.t.n && old < 6 && seen < 600; k++) {
			struct ent *x = &r.t.e[k];
			u64 size = x->size;

			if (x->dir || x->tag || !ascii(x->path) ||
			    (x->attr & (ATTR_INTEG | 1)))
				continue;
			seen++;
			snprintf(at, sizeof(at), "/%.600s", x->path);
			snprintf(up, sizeof(up), "%.*s", (int)(strrchr(at, '/') - at), at);
			snprintf(in, sizeof(in), "%.600s/old name", up);
			page_ids(test, r.s, at, &was);
			if (!was.other && !(was.same && mine < 4))
				continue;
			mine += !was.other;
			found += !!was.other;
			old++;

			/* no page is written by a rename and a move */
			do_move(test, &r, at, in);
			run_commit(test, &r);
			page_ids(test, r.s, in, &is);
			KUNIT_EXPECT_EQ(test, is.sum, was.sum);
			flagged += !!was.flags;
			KUNIT_EXPECT_EQ(test, is.flags, 0);
			do_move(test, &r, in, to);
			run_commit(test, &r);
			page_ids(test, r.s, to, &is);
			KUNIT_EXPECT_EQ(test, is.sum, was.sum);
			KUNIT_EXPECT_GT(test, is.other, 0);
			do_move(test, &r, to, at);
			run_commit(test, &r);
			page_ids(test, r.s, at, &is);
			KUNIT_EXPECT_EQ(test, is.sum, was.sum);
			/* a page that is written */
			do_trunc(test, &r, at, size > CS ? size - CS : 0);
			run_commit(test, &r);
			if (!r.small)
				do_append(test, &r, at, 100000);
			run_commit(test, &r);
			page_ids(test, r.s, at, &was);
			KUNIT_EXPECT_LE(test, was.other, is.other);
			/* the last page may be gone, but none is unwritten */
			KUNIT_EXPECT_TRUE(test, was.same || !was.other);
			wrote += !!was.same;
			do_move(test, &r, at, to);
			run_commit(test, &r);
			page_ids(test, r.s, to, &is);
			KUNIT_EXPECT_EQ(test, is.sum, was.sum);
			KUNIT_EXPECT_EQ(test, is.same, 0);
			do_trunc(test, &r, to, size / 3);
			run_commit(test, &r);
			page_ids(test, r.s, to, &is);
			KUNIT_EXPECT_TRUE(test, is.same || !is.other);
			do_delete(test, &r, to);
			run_commit(test, &r);
			k = -1;		/* the list is another now */
		}
		KUNIT_EXPECT_TRUE(test, old || !strstr(v[i].name, "old"));
		do_rmdir(test, &r, "/old pages");
		run_stop(test, &r);
	}
	KUNIT_EXPECT_GE(test, wrote, 2);
	KUNIT_EXPECT_GE(test, flagged, 2);
	printf("        # %u files with a page of another folder, %u without; ",
	       found, mine);
	printf("%u had one written again\n", wrote);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The stream table of the unnamed data in record @f, which has no pages */
static u8 *data_table(struct kunit *test, struct file *f)
{
	u32 i;

	for (i = 0xA8; i < 0x320 - 0x160 && (refs_le32(f->rec + i) != 0x88 ||
					     refs_le32(f->rec + i + 0x0C) != 0x120); i += 4)
		;
	KUNIT_ASSERT_TRUE(test, i < 0x320 - 0x160);
	return f->rec + i;
}

/* The row counts +0x20 of file @path and of its data become @rec and @tab */
static void counts_put(struct kunit *test, struct run *r, const char *path, u64 rec,
		       u64 tab)
{
	struct file *a = calloc(2, sizeof(*a));

	KUNIT_ASSERT_NOT_NULL(test, a);
	rows_of(test, r->s, path, &a[0], &a[1]);
	refs_put_le64(a[0].rec + 0x20, rec);
	refs_put_le64(data_table(test, &a[0]) + 0x20, tab);
	KUNIT_ASSERT_EQ(test, row_do(r->s, a[0].dir, a[0].key, a[0].klen, a[0].rec,
				     a[0].len, true, a[0].flags), 0);
	free(a);
}

/*
 * They are @rec and @tab; with a page below the data's root (@level) its count is
 * the real one, unless @tab says otherwise
 */
static void counts_are(struct kunit *test, struct run *r, const char *path, u32 level,
		       u64 rec, u64 tab)
{
	struct file *a = calloc(2, sizeof(*a));
	struct refs_volume *vol;
	struct refs_tree t = { };
	u64 pages, rows;

	KUNIT_ASSERT_NOT_NULL(test, a);
	rows_of(test, r->s, path, &a[0], &a[1]);
	KUNIT_ASSERT_EQ(test, refs_volume_open(r->s->ov, NULL, &vol), 0);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.table_id = a[0].dir;
	t.emb = data_table(test, &a[0]);
	t.emb_len = 0x160;
	KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pages, &rows), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(a[0].rec + 0x20), rec);
	KUNIT_EXPECT_EQ(test, refs_le64(t.emb + 0x20), level && !tab ? rows : tab);
	KUNIT_EXPECT_EQ(test, t.emb[0x88 + 0x0C], level);
	KUNIT_EXPECT_TRUE(test, !level || rows > 3);
	refs_volume_close(vol);
	free(a);
}

/*
 * Files whose row counts are below what is there, below 0 too, as Windows leaves
 * them (F-V1X-045 (b)): read, given pages, cut back to a root without, given
 * streams until the record has pages, moved and deleted. The writer counts anew
 */
static void w1x_low_counts(struct kunit *test)
{
	static const char * const path[] = { "/low/one", "/low/two", "/low/three" };
	const u64 none = U64_MAX;
	struct file *f = calloc(2, sizeof(*f));
	u8 *b = calloc(1, 5000), n16[2];
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k, paged = 0;

	KUNIT_ASSERT_TRUE(test, f && b);
	refs_wver_test_old = true;
	nv = wide_vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct run r;

		run_start(test, &r, v[i].dev);
		if (r.small) {
			run_stop(test, &r);
			continue;
		}
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/low"), 0);
		for (j = 0; j < 3; j++)
			do_create(test, &r, path[j], CS);
		/* one, two and three extents; the word says -1 */
		for (k = 1; k < 3; k++)
			for (j = k; j < 3; j++)
				do_append(test, &r, path[j], CS);
		run_commit(test, &r);
		for (j = 0; j < 3; j++) {
			counts_are(test, &r, path[j], 0, 0, 0);
			counts_put(test, &r, path[j], none, none);
		}
		run_commit(test, &r);
		for (j = 0; j < 3; j++)
			counts_are(test, &r, path[j], 0, none, none);
		/* a change that leaves the rows of the roots, then pages */
		do_trunc(test, &r, path[2], 3 * CS - 5);
		run_commit(test, &r);
		counts_are(test, &r, path[2], 0, none, none);
		for (k = 0; k < 4; k++)
			for (j = 0; j < 3; j++)
				do_append(test, &r, path[j], CS);
		run_commit(test, &r);
		for (j = 0; j < 3; j++) {
			counts_are(test, &r, path[j], 1, none, 0);
			/* as Windows has it with the rows of before missing */
			counts_put(test, &r, path[j], none, j ? 4 : none);
		}
		run_commit(test, &r);
		do_append(test, &r, path[0], CS);
		do_append(test, &r, path[1], CS);
		run_commit(test, &r);
		counts_are(test, &r, path[0], 1, none, 0);
		do_trunc(test, &r, path[2], 2 * CS);
		run_commit(test, &r);
		counts_are(test, &r, path[2], 0, none, 0);
		counts_put(test, &r, path[2], none, none);
		for (k = 0; k < 6 && is_12(r.s); k++) {
			struct ent *x = tree_find(&r.t, path[2]);

			name_row(f, dir_of(test, r.s, "/low"), "three", 1);
			refs_put_le16(n16, 'a' + k);
			r.now += 1000;
			KUNIT_ASSERT_EQ(test, stream_at(r.s, f, n16, 1, b, 5000, r.now), 0);
			x->t[1] = r.now;
			x->t[2] = r.now;
			run_commit(test, &r);
			rows_of(test, r.s, path[2], &f[0], &f[1]);
			paged += f->rec[0xA8 + 0x0C];
			/* the parts of 5,000 bytes and the data's row */
			KUNIT_EXPECT_EQ(test, refs_le64(f->rec + 0x20),
					f->rec[0xA8 + 0x0C] ? 1 + 2 * (k + 1) : 0);
		}
		do_delete(test, &r, path[0]);
		run_commit(test, &r);
		do_move(test, &r, path[1], "/low/other");
		run_commit(test, &r);
		do_delete(test, &r, "/low/other");
		do_delete(test, &r, path[2]);
		do_rmdir(test, &r, "/low");
		run_stop(test, &r);
	}
	KUNIT_EXPECT_GT(test, paged, 0);
	free(b);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The row count +0x20 of the object table's root page becomes @count, for good */
static void obj_count_put(struct kunit *test, struct ws *s, u64 count)
{
	const unsigned int idx = refs_wtx_role(s->w.tx, REFS_ROOT_OBJECT);
	struct refs_pageref old, nw;
	struct refs_wtx_tbl tbl;
	struct refs_wnode n;

	KUNIT_ASSERT_EQ(test, refs_wtx_tbl(s->w.tx, idx, &tbl), 0);
	old = *refs_wtx_root(s->w.tx, idx);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(s->w.tx, &tbl, &old, true, &n), 0);
	n.tree_rows = count;
	KUNIT_ASSERT_EQ(test, refs_wtx_put(s->w.tx, &n, &old, &nw), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_set_root(s->w.tx, idx, &nw), 0);
	KUNIT_ASSERT_EQ(test, refs_wsess_done(&s->w, 0, 0), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
}

/*
 * The count as stored on @dev and the rows there are. No reader refuses it: the
 * open, the walk of a volume not shut down cleanly, the tree writer's check
 */
static void obj_count_is(struct kunit *test, struct refs_dev *dev, u64 *count,
			 u64 *rows)
{
	const struct refs_wpolicy *pol;
	struct refs_page *pg = NULL;
	struct refs_volume *vol;
	struct refs_tree t = {};
	struct refs_wtree wt;
	u64 pages;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_intact(vol), 0);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &vol->ck.roots[REFS_ROOT_OBJECT];
	t.table_id = REFS_TID_OBJECT;
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
	*count = pg->tree_rows;
	KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pages, rows), 0);
	KUNIT_EXPECT_EQ(test, pg->pages_below, pages);
	refs_page_put(pg);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(refs_wver_key(&vol->vbr), &pol), 0);
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&wt, &t, pol), 0);
	KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt), 0);
	refs_wtree_close(&wt);
	refs_volume_close(vol);
}

#define LOW_DIRS	8

/*
 * Windows leaves the row count of the object table too low, for a folder it made
 * and removed before its row was written (F-V1X-045 (b)), below 0 too: folders
 * come and go until fewer rows are left than are missing. The first change of the
 * mount is one of the table itself (@how 0), or of a row in it, by a change in a
 * folder, in the same transaction (1) or in one before (2)
 */
static void w1x_low_objects(struct kunit *test)
{
	static const u64 low[] = { 1, 5, 0, U64_MAX, U64_MAX - 3 };
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k, how;
	char path[32];
	u64 has, stored;

	refs_wver_test_old = true;
	nv = wide_vols_j(test, v);
	for (i = 0; i < nv; i++) {
		obj_count_is(test, v[i].dev, &stored, &has);
		for (j = 0; j < 3 * ARRAY_SIZE(low); j++) {
			struct ws *s = calloc(1, sizeof(*s));
			u64 want = low[j / 3], count, rows, before;
			struct run r;

			how = j % 3;
			KUNIT_ASSERT_NOT_NULL(test, s);
			run_start(test, &r, v[i].dev);
			if (r.small) {
				run_stop(test, &r);
				free(s);
				break;
			}
			/* an image of Windows' own with a low count */
			if (stored != has)
				r.was.warnings--;
			for (k = 0; k < LOW_DIRS; k++) {
				snprintf(path, sizeof(path), "/low %u", k);
				KUNIT_ASSERT_EQ(test, do_mkdir(&r, path), 0);
			}
			run_commit(test, &r);
			obj_count_is(test, r.s->ov, &count, &before);
			KUNIT_EXPECT_EQ(test, count, before);
			/* 1 and 5 are what is missing, the others what is stored */
			if (want && want < 16)
				want = before - want;
			obj_count_put(test, r.s, want);
			/* the same volume mounted anew, as Windows left it */
			KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
			*s = *r.s;
			free(r.s);
			tree_put(&r.t);
			obj_count_is(test, s->ov, &count, &rows);
			KUNIT_EXPECT_EQ(test, count, want);
			KUNIT_EXPECT_EQ(test, rows, before);

			run_start(test, &r, s->ov);
			/* the checker's warning goes with the first commit */
			KUNIT_EXPECT_GT(test, r.was.warnings, 0);
			r.was.warnings--;
			/* counted before the first change, then kept */
			KUNIT_EXPECT_FALSE(test, r.s->w.tx->obj_counted);
			if (how)
				do_create(test, &r, "/file", 0);
			if (how == 2)
				run_commit(test, &r);
			for (k = 0; k < 2; k++) {
				snprintf(path, sizeof(path), "/new %u", k);
				KUNIT_ASSERT_EQ(test, do_mkdir(&r, path), 0);
			}
			for (k = 0; k < LOW_DIRS; k++) {
				snprintf(path, sizeof(path), "/low %u", k);
				do_rmdir(test, &r, path);
				if (k != 3)
					continue;
				run_commit(test, &r);
				KUNIT_EXPECT_TRUE(test, r.s->w.tx->obj_counted);
			}
			do_rmdir(test, &r, "/new 0");
			do_rmdir(test, &r, "/new 1");
			run_commit(test, &r);
			obj_count_is(test, r.s->ov, &count, &rows);
			KUNIT_EXPECT_EQ(test, count, rows);
			KUNIT_EXPECT_EQ(test, rows, before - LOW_DIRS);
			if (v[i].built)
				strict_at(test, r.s->ov, false);
			run_stop(test, &r);
			ws_free(s);
			free(s);
		}
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A change of one stream writes some pages of the record: it mixes IDs */
static void w1x_ns_mixed_ids(struct kunit *test)
{
	static const u32 size[] = { 40000, 30000, 0, 50000, 20000 };
	struct file *f = calloc(1, sizeof(*f));
	u8 *b = malloc(STREAM_MAX), *got = malloc(STREAM_MAX), n16[2];
	struct vol v[MAX_VOLS];
	u32 nv, i, k, m, states = 0;
	int ret;

	KUNIT_ASSERT_TRUE(test, f && b && got);
	refs_wver_test_old = true;
	nv = wide_vols_j(test, v);
	for (i = 0; i < nv; i++) {
		static const char * const at[] = { "/mix a/file", "/mix b/file",
						   "/mix c/name" };
		struct snaps l = {};
		struct page_ids ids;
		struct look first;
		struct run r;

		look_at(test, v[i].dev, &first);
		run_start(test, &r, v[i].dev);
		if (!is_12(r.s) || (!v[i].built && entries(first.text) > 20)) {
			free(first.text);
			run_stop(test, &r);
			continue;
		}
		l.text[l.n++] = first.text;
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/mix a"), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/mix b"), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/mix c"), 0);
		snap(test, r.s, &l);
		do_create(test, &r, at[0], 0);
		for (m = 0; m < 3; m++) {
			if (m) {
				do_move(test, &r, at[m - 1], at[m]);
				snap(test, r.s, &l);
				page_ids(test, r.s, at[m], &ids);
				KUNIT_EXPECT_EQ(test, ids.same, 0);
			}
			name_row(f, dir_of(test, r.s, m ? m == 1 ? "/mix b" : "/mix c" :
					   "/mix a"), m == 2 ? "name" : "file", 1);
			for (k = 0; k < ARRAY_SIZE(size); k++) {
				if (m && k != m)
					continue;
				refs_put_le16(n16, 'a' + k);
				memset(b, 'A' + k + 8 * m, size[k]);
				r.now += 1000;
				do {
					refs_wsess_margin_use(&r.s->w, true);
					ret = stream_at(r.s, f, n16, 1, b, size[k], r.now);
					if (ret == -EAGAIN)
						snap(test, r.s, &l);
				} while (ret == -EAGAIN);
				KUNIT_ASSERT_EQ(test, ret, 0);
			}
			snap(test, r.s, &l);
			page_ids(test, r.s, at[m], &ids);
			KUNIT_EXPECT_GT(test, ids.same, 0);
			KUNIT_EXPECT_EQ(test, !!ids.other, !!m);
			for (k = 0; k < ARRAY_SIZE(size); k++) {
				struct refs_volume *vol;
				u32 was = !k || k > m ? 0 : k;

				KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
				row_now(test, vol, f->dir, f, f);
				refs_put_le16(n16, 'a' + k);
				memset(b, 'A' + k + 8 * was, size[k]);
				KUNIT_EXPECT_EQ(test, stream_get(test, vol, f, n16, 1, got),
						size[k]);
				KUNIT_EXPECT_TRUE(test, !memcmp(b, got, size[k]));
				refs_volume_close(vol);
			}
		}
		do_delete(test, &r, at[2]);
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
		states += cuts_ok(test, r.s, v[i].dev, &l);
		snaps_put(&l);
		tree_put(&r.t);
		ws_free(r.s);
		free(r.s);
	}
	printf("        # %u states\n", states);
	free(got);
	free(b);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* Moves, cut at every write: a file is in one of the folders, never in two */
static void w1x_ns_move_cuts(struct kunit *test)
{
	static const char * const step[][2] = {
		{ "/cut a/one", "/cut b/one" }, { "/cut b/one", "/cut c/two" },
		{ "/cut c/two", "/cut a/three" }, { "/cut a/three", "/cut b/old" },
		{ "/cut b/old", "/cut c/keep" } };
	struct file *f = calloc(2, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, pages, states = 0, paged = 0;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct snaps l = {};
		struct look first;
		struct run r;

		look_at(test, v[i].dev, &first);
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			continue;
		}
		l.text[l.n++] = first.text;
		run_start(test, &r, v[i].dev);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut a"), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut b"), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut c"), 0);
		snap(test, r.s, &l);
		do_create(test, &r, "/cut a/one", v[i].built ? 0 : 70000);
		do_create(test, &r, "/cut b/old", 0);
		do_create(test, &r, "/cut c/keep", 0);
		snap(test, r.s, &l);
		for (k = 0; k < ARRAY_SIZE(step); k++) {
			do_move(test, &r, step[k][0], step[k][1]);
			snap(test, r.s, &l);
		}
		do_delete(test, &r, "/cut c/keep");
		snap(test, r.s, &l);
		/* and one of Windows with pages, written in the second folder */
		for (k = 0; k < r.t.n; k++) {
			const struct ent *x = &r.t.e[k];
			char from[700];

			snprintf(from, sizeof(from), "/%.600s", x->path);
			if (x->dir || x->tag || !ascii(x->path) || x->attr & ATTR_INTEG)
				continue;
			rows_of(test, r.s, from, &f[0], &f[1]);
			pages = own_pages(test, r.s, &f[0]);
			if (!pages)
				continue;
			do_move(test, &r, from, "/cut b/paged");
			snap(test, r.s, &l);
			do_append(test, &r, "/cut b/paged", 70000);
			snap(test, r.s, &l);
			do_move(test, &r, "/cut b/paged", "/cut c/paged");
			snap(test, r.s, &l);
			paged++;
			break;
		}
		do_rmdir(test, &r, "/cut a");
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
		states += cuts_ok(test, r.s, v[i].dev, &l);
		snaps_put(&l);
		run_stop(test, &r);
	}
	printf("        # %u states, %u files with pages\n", states, paged);
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * What is left of removed folder @id, @own its record of before: one byte of
 * it says so, on 1.2 its row below @parent stays (F-V1X-053). False when the
 * object is gone, with that row.
 */
static bool kept_is(struct kunit *test, struct run *r, u64 id, u64 parent,
		    const struct file *own, u32 fwds)
{
	bool pc = refs_wver_key(r->s->w.tx->pc->v) == REFS_WVER_12;
	struct file *key = calloc(2, sizeof(*key)), *now = key + 1;
	struct refs_volume *vol;
	struct refs_object o;
	struct refs_tree t = { .table_id = id, .root = &o.root };
	struct id_count c = {};
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, key);
	KUNIT_ASSERT_EQ(test, refs_volume_open(r->s->ov, NULL, &vol), 0);
	ret = refs_obj_lookup(vol, id, &o);
	KUNIT_EXPECT_EQ(test, pc_row(test, r->s, parent, id), pc && !ret);
	if (!ret) {
		own_key(key, id);
		row_now(test, vol, id, key, now);
		KUNIT_EXPECT_EQ(test, refs_le32(now->rec + SI + 0x24), 1);
		refs_put_le32(now->rec + SI + 0x24, 0);
		KUNIT_EXPECT_EQ(test, now->flags, own->flags);
		KUNIT_ASSERT_EQ(test, now->len, own->len);
		KUNIT_EXPECT_TRUE(test, !memcmp(now->rec, own->rec, own->len));
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, id_count_cb, &c, NULL), 0);
		KUNIT_EXPECT_EQ(test, c.names, 0);
		KUNIT_EXPECT_EQ(test, c.fwds, fwds);
	}
	refs_volume_close(vol);
	free(key);
	return !ret;
}

/* T123: a removed folder whose files moved away stays until the last is gone */
static void w1x_ns_kept(struct kunit *test)
{
	struct file *f = calloc(3, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], a[300], b[300], p[11][340];
		struct run r;
		u64 up, id, top, two, free0;
		u32 data, pass;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		data = !r.small;
		up = dir_of(test, r.s, d);
		snprintf(a, sizeof(a), "%s/kept", d);
		snprintf(b, sizeof(b), "%s/other", d);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
		snprintf(p[0], sizeof(p[0]), "%s/one", a);
		snprintf(p[1], sizeof(p[1]), "%s/two", a);
		snprintf(p[2], sizeof(p[2]), "%s/one", b);
		snprintf(p[3], sizeof(p[3]), "%s/two", b);
		snprintf(p[4], sizeof(p[4]), "%s/new name", b);
		snprintf(p[5], sizeof(p[5]), "%s/moved on", d);
		snprintf(p[6], sizeof(p[6]), "%s/inner", a);
		snprintf(p[7], sizeof(p[7]), "%s/inner/file", a);
		snprintf(p[8], sizeof(p[8]), "%s/plain", b);
		snprintf(p[9], sizeof(p[9]), "%s/second", a);
		snprintf(p[10], sizeof(p[10]), "%s/second/file", a);
		/* the last file is deleted, and in the second pass replaced */
		for (pass = 0; pass < 2; pass++) {
			KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
			do_create(test, &r, p[0], 70000 * data);
			do_create(test, &r, p[1], 10 * data);
			do_move(test, &r, p[0], p[2]);
			run_commit(test, &r);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, a, NULL, 0, 0),
					-ENOTEMPTY);
			do_move(test, &r, p[1], p[3]);
			run_commit(test, &r);
			folder_rows(test, r.s, a, &f[0], &f[1]);
			id = refs_le64(f[0].rec);
			do_rmdir(test, &r, a);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, a, NULL, 0, 0),
					-ENOENT);
			run_commit(test, &r);
			KUNIT_ASSERT_TRUE(test, kept_is(test, &r, id, up, &f[1], 2));
			/* its files change, and move on, as any other */
			if (data)
				do_append(test, &r, p[2], 5000);
			do_move(test, &r, p[2], p[4]);
			run_commit(test, &r);
			do_move(test, &r, p[4], p[5]);
			run_commit(test, &r);
			KUNIT_ASSERT_TRUE(test, kept_is(test, &r, id, up, &f[1], 2));
			/* the name is free; the ID is not */
			KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
			KUNIT_EXPECT_NE(test, dir_of(test, r.s, a), id);
			do_rmdir(test, &r, a);
			do_delete(test, &r, p[3]);
			run_commit(test, &r);
			KUNIT_ASSERT_TRUE(test, kept_is(test, &r, id, up, &f[1], 1));
			do_create(test, &r, p[8], 0);
			run_commit(test, &r);
			run_commit(test, &r);
			free0 = refs_w1x_free_pages(r.s->w.al1);
			if (pass)
				do_move(test, &r, p[8], p[5]);
			else
				do_delete(test, &r, p[5]);
			run_commit(test, &r);
			run_commit(test, &r);
			KUNIT_EXPECT_FALSE(test, kept_is(test, &r, id, up, &f[1], 0));
			KUNIT_EXPECT_GT(test, refs_w1x_free_pages(r.s->w.al1), free0);
			do_delete(test, &r, pass ? p[5] : p[8]);
		}
		/*
		 * two below a folder that goes: their rows keep naming it, also
		 * when it is kept for a file of its own first
		 */
		for (pass = 0; pass < 2; pass++) {
			run_commit(test, &r);
			run_commit(test, &r);
			free0 = refs_w1x_free_pages(r.s->w.al1);
			KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
			KUNIT_ASSERT_EQ(test, do_mkdir(&r, p[6]), 0);
			KUNIT_ASSERT_EQ(test, do_mkdir(&r, p[9]), 0);
			do_create(test, &r, p[7], 0);
			do_create(test, &r, p[10], 0);
			do_move(test, &r, p[7], p[2]);
			do_move(test, &r, p[10], p[3]);
			if (pass) {
				do_create(test, &r, p[0], 0);
				do_move(test, &r, p[0], p[8]);
			}
			run_commit(test, &r);
			top = dir_of(test, r.s, a);
			folder_rows(test, r.s, p[9], &f[0], &f[1]);
			two = refs_le64(f[0].rec);
			do_rmdir(test, &r, p[9]);
			folder_rows(test, r.s, p[6], &f[0], &f[1]);
			id = refs_le64(f[0].rec);
			do_rmdir(test, &r, p[6]);
			run_commit(test, &r);
			KUNIT_ASSERT_TRUE(test, kept_is(test, &r, id, top, &f[1], 1));
			folder_rows(test, r.s, a, &f[2], &f[0]);
			do_rmdir(test, &r, a);
			run_commit(test, &r);
			KUNIT_EXPECT_EQ(test, kept_is(test, &r, top, up, &f[0], 1),
					!!pass);
			KUNIT_ASSERT_TRUE(test, kept_is(test, &r, id, top, &f[1], 1));
			/* a new folder in its place is another one */
			KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
			do_delete(test, &r, p[2]);
			run_commit(test, &r);
			KUNIT_EXPECT_FALSE(test, kept_is(test, &r, id, top, &f[1], 0));
			do_rmdir(test, &r, a);
			run_commit(test, &r);
			if (pass) {
				do_delete(test, &r, p[8]);
				run_commit(test, &r);
				KUNIT_EXPECT_FALSE(test, kept_is(test, &r, top, up,
								 &f[0], 0));
			}
			do_delete(test, &r, p[3]);
			run_commit(test, &r);
			KUNIT_EXPECT_FALSE(test, kept_is(test, &r, two, top, &f[1], 0));
			run_commit(test, &r);
			run_commit(test, &r);
			KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(r.s->w.al1), free0);
		}
		do_rmdir(test, &r, b);
		run_stop(test, &r);

		/* a row below it of a folder that was not removed is damage */
		run_start(test, &r, v[i].dev);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
		if (is_12(r.s)) {
			KUNIT_ASSERT_EQ(test, refs_pc_add(r.s->w.tx, dir_of(test, r.s, a),
							  dir_of(test, r.s, b)), 0);
			KUNIT_EXPECT_EQ(test, run_op(&r, WS_RMDIR, a, NULL, 0, 0),
					-REFS_EFSCORRUPTED);
			KUNIT_EXPECT_NE(test, dir_of(test, r.s, a), 0ULL);
		}
		tree_put(&r.t);
		ws_free(r.s);
		free(r.s);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static void w1x_ns_kept_cuts(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, states = 0;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct snaps l = {};
		struct look first;
		struct run r;

		look_at(test, v[i].dev, &first);
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			continue;
		}
		l.text[l.n++] = first.text;
		run_start(test, &r, v[i].dev);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut a"), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut b"), 0);
		snap(test, r.s, &l);
		do_create(test, &r, "/cut a/one", v[i].built ? 0 : 70000);
		do_create(test, &r, "/cut a/two", 0);
		do_create(test, &r, "/cut b/new", 0);
		snap(test, r.s, &l);
		do_move(test, &r, "/cut a/one", "/cut b/one");
		do_move(test, &r, "/cut a/two", "/cut b/two");
		snap(test, r.s, &l);
		do_rmdir(test, &r, "/cut a");
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut c"), 0);
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut c/low"), 0);
		snap(test, r.s, &l);
		do_create(test, &r, "/cut c/low/file", 0);
		snap(test, r.s, &l);
		do_move(test, &r, "/cut c/low/file", "/cut b/low");
		snap(test, r.s, &l);
		do_rmdir(test, &r, "/cut c/low");
		snap(test, r.s, &l);
		do_rmdir(test, &r, "/cut c");
		snap(test, r.s, &l);
		do_delete(test, &r, "/cut b/low");
		snap(test, r.s, &l);
		do_move(test, &r, "/cut b/one", "/cut one");
		snap(test, r.s, &l);
		do_delete(test, &r, "/cut b/two");
		snap(test, r.s, &l);
		do_move(test, &r, "/cut b/new", "/cut one");
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
		states += cuts_ok(test, r.s, v[i].dev, &l);
		snaps_put(&l);
		run_stop(test, &r);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A rename nobody may do: the answer, and nothing changed */
static void over_refused(struct kunit *test, struct run *r, const char *path,
			 const char *dst, int want)
{
	run_commit(test, r);
	KUNIT_EXPECT_EQ(test, core_move(test, r->s, path, dst, r->now), want);
	untouched_since(test, r->s);
}

/*
 * A folder gets the name of an empty one, as rename(2) says: that one is
 * removed as rmdir removes it, the other renamed or moved, in one commit
 */
static void w1x_ns_over_dir(struct kunit *test)
{
	struct file *f = calloc(5, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i, pass;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		char d[256], a[300], b[300], x[340], p[6][440], name[160];
		struct refs_volume *vol;
		struct refs_object o;
		u64 up, id, sub, free0;
		struct run r;

		run_start(test, &r, v[i].dev);
		work_dir(&r, d, sizeof(d));
		up = dir_of(test, r.s, d);
		snprintf(a, sizeof(a), "%s/over a", d);
		snprintf(b, sizeof(b), "%s/over b", d);
		snprintf(x, sizeof(x), "%s/OVER b", d);
		snprintf(p[0], sizeof(p[0]), "%s/file", a);
		snprintf(p[1], sizeof(p[1]), "%s/in b", b);
		snprintf(p[2], sizeof(p[2]), "%s/file", b);
		snprintf(p[3], sizeof(p[3]), "%s/over file", d);
		snprintf(p[4], sizeof(p[4]), "%s/in b/low", b);
		memset(name, 'n', sizeof(name));
		name[150] = 0;
		snprintf(p[5], sizeof(p[5]), "%s/%s", d, name);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		do_create(test, &r, p[0], 0);
		run_commit(test, &r);
		run_commit(test, &r);
		free0 = refs_w1x_free_pages(r.s->w.al1);

		/* in one folder; the second time it is new in the transaction */
		for (pass = 0; pass < 2; pass++) {
			KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
			if (!pass)
				run_commit(test, &r);
			id = dir_of(test, r.s, b);
			sub = dir_of(test, r.s, a);
			if (!pass) {
				folder_rows(test, r.s, a, &f[0], &f[1]);
				do_move(test, &r, a, b);
				run_commit(test, &r);
				folder_is(test, &r, b, &f[0], &f[1]);
			} else {
				do_move(test, &r, a, b);
				run_commit(test, &r);
			}
			KUNIT_EXPECT_EQ(test, dir_of(test, r.s, b), sub);
			KUNIT_EXPECT_FALSE(test, pc_row(test, r.s, up, id));
			KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
			KUNIT_EXPECT_EQ(test, refs_obj_lookup(vol, id, &o), -ENOENT);
			refs_volume_close(vol);
			do_move(test, &r, b, a);
			run_commit(test, &r);
			run_commit(test, &r);
			KUNIT_EXPECT_EQ(test, refs_w1x_free_pages(r.s->w.al1), free0);
		}

		/* what rename(2) refuses */
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, p[1]), 0);
		do_create(test, &r, p[3], 0);
		over_refused(test, &r, a, b, -ENOTEMPTY);
		over_refused(test, &r, p[1], b, -ENOTEMPTY);
		over_refused(test, &r, a, p[3], -ENOTDIR);
		over_refused(test, &r, p[3], b, -EISDIR);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, p[4]), 0);
		over_refused(test, &r, b, p[4], -EINVAL);
		do_rmdir(test, &r, p[4]);

		/* from another folder, under another name, and back over one */
		run_commit(test, &r);
		folder_rows(test, r.s, a, &f[0], &f[1]);
		id = dir_of(test, r.s, p[1]);
		do_move(test, &r, a, p[1]);
		run_commit(test, &r);
		folder_is(test, &r, p[1], &f[0], &f[1]);
		KUNIT_EXPECT_FALSE(test, pc_row(test, r.s, up, refs_le64(f[0].rec)));
		KUNIT_EXPECT_FALSE(test, pc_row(test, r.s, dir_of(test, r.s, b), id));
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		do_move(test, &r, p[1], a);
		/* the empty one in another case: the name as given (F-WR-144) */
		r.now += 1000;
		KUNIT_ASSERT_EQ(test, core_move(test, r.s, a, x, r.now), 0);
		tree_del(&r.t, b, r.now);
		tree_move(&r.t, a, x, r.now);
		run_commit(test, &r);
		do_move(test, &r, x, a);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);

		/* names that make the record move its rows into a page */
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, p[5]), 0);
		do_move(test, &r, a, p[5]);
		run_commit(test, &r);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		do_move(test, &r, p[5], a);
		run_commit(test, &r);

		/* a file that left the empty one: it is kept for it, as by rmdir */
		do_create(test, &r, p[2], 0);
		do_move(test, &r, p[2], p[1]);
		do_delete(test, &r, p[3]);
		do_move(test, &r, p[1], p[3]);
		run_commit(test, &r);
		folder_rows(test, r.s, b, &f[2], &f[3]);
		id = refs_le64(f[2].rec);
		do_move(test, &r, a, b);
		run_commit(test, &r);
		KUNIT_ASSERT_TRUE(test, kept_is(test, &r, id, up, &f[3], 1));
		KUNIT_EXPECT_TRUE(test, dir_of(test, r.s, b) != id);
		do_delete(test, &r, p[3]);
		run_commit(test, &r);
		KUNIT_EXPECT_FALSE(test, kept_is(test, &r, id, up, &f[3], 0));

		do_delete(test, &r, p[2]);
		do_rmdir(test, &r, b);
		run_stop(test, &r);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The same, cut at every write: one folder or the other, never none */
static void w1x_ns_over_dir_cuts(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, states = 0;

	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct snaps l = {};
		struct look first;
		struct run r;

		look_at(test, v[i].dev, &first);
		if (!v[i].built && entries(first.text) > 20) {
			free(first.text);
			continue;
		}
		l.text[l.n++] = first.text;
		run_start(test, &r, v[i].dev);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut a"), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut b"), 0);
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut a/low"), 0);
		snap(test, r.s, &l);
		do_create(test, &r, "/cut a/low/one", 0);
		snap(test, r.s, &l);
		do_move(test, &r, "/cut a/low", "/cut b");
		snap(test, r.s, &l);
		do_move(test, &r, "/cut b", "/cut a");
		snap(test, r.s, &l);
		/* over one that is kept */
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, "/cut b"), 0);
		do_move(test, &r, "/cut a/one", "/cut one");
		snap(test, r.s, &l);
		do_move(test, &r, "/cut b", "/cut a");
		snap(test, r.s, &l);
		do_delete(test, &r, "/cut one");
		do_rmdir(test, &r, "/cut a");
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
		states += cuts_ok(test, r.s, v[i].dev, &l);
		snaps_put(&l);
		run_stop(test, &r);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- folders with integrity (T079, T124) ---- */

/*
 * A new folder "Safe" where integrity is switched on as Windows does it: the
 * word in its root page, the attribute in its record and in its parent's row
 * (F-V1X-052 (a))
 */
static void safe_add(struct kunit *test, struct ws *s)
{
	struct file *f = calloc(3, sizeof(*f));
	struct refs_wtx_tbl tbl = { .schema = 0x130 };
	struct refs_wtx *tx;
	struct refs_pageref old, nw;
	u8 okey[REFS_OBJ_KEY_LEN], oval[256];
	struct refs_row row = { .key = okey, .key_len = sizeof(okey), .val = oval };
	struct refs_object o;
	struct refs_wnode n;
	u64 id;

	KUNIT_ASSERT_NOT_NULL(test, f);
	tbl.cmp = refs_ns_cmp_of(REFS_WVER_11, false);
	new_name(f, 0x600, "Safe", 0);
	KUNIT_ASSERT_EQ(test, mkdir_at(s, f, NOW, &id), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	folder_rows(test, s, "/Safe", &f[1], &f[2]);
	refs_put_le32(f[1].rec + REF_ATTR, 0x10000000U | ATTR_INTEG);
	refs_put_le32(f[2].rec + SI + SI_ATTR, 0x10U | ATTR_INTEG);
	KUNIT_ASSERT_EQ(test, row_do(s, 0x600, f[1].key, f[1].klen, f[1].rec, f[1].len,
				     true, f[1].flags), 0);
	KUNIT_ASSERT_EQ(test, row_do(s, id, f[2].key, f[2].klen, f[2].rec, f[2].len,
				     true, f[2].flags), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	tx = s->w.tx;
	refs_wobj_key(okey, id);
	KUNIT_ASSERT_EQ(test, refs_wobj_get(tx, id, oval, sizeof(oval), &row.val_len,
					    NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_parse(&row, 0, &o), 0);
	tbl.table_id = id;
	old = o.root;
	KUNIT_ASSERT_EQ(test, refs_wtx_load(tx, &tbl, &old, true, &n), 0);
	n.root16 = 2;
	KUNIT_ASSERT_EQ(test, refs_wtx_put(tx, &n, &old, &nw), 0);
	refs_wnode_release(&n);
	KUNIT_ASSERT_EQ(test, refs_wtx_obj_root(tx, id, &nw), 0);
	KUNIT_ASSERT_EQ(test, refs_wsess_done(&s->w, 0, 0), 0);
	free(f);
}

/* The volumes, the built ones wide and with a folder with integrity */
static u32 safe_vols(struct kunit *test, struct vol *v)
{
	u32 nv = wide_vols_j(test, v), i;

	for (i = 0; i < nv && v[i].built; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		u64 bytes = v[i].dev->size;
		u8 *img = malloc(bytes);
		struct look l;

		KUNIT_ASSERT_TRUE(test, s && img);
		start(test, s, v[i].dev);
		safe_add(test, s);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(s->ov, 0, img, bytes), 0);
		ws_free(s);
		free(s);
		refs_dev_put(v[i].dev);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &v[i].dev), 0);
		free(img);
		look_at(test, v[i].dev, &l);
		KUNIT_EXPECT_STREQ(test, l.c.first, "");
		free(l.text);
	}
	return nv;
}

/* A folder with integrity (@on) or without; false for none */
static bool sums_dir(struct run *r, bool on, char *path, size_t len)
{
	u32 i;

	for (i = 0; i < r->t.n; i++) {
		const struct ent *x = &r->t.e[i];

		if (!x->dir || x->tag || x->attr & 1 || !ascii(x->path) ||
		    strlen(x->path) > 100 || !(x->attr & ATTR_INTEG) == on)
			continue;
		snprintf(path, len, "/%s", x->path);
		return true;
	}
	return false;
}

/* @path is a file with checksums (@on), or without, as its record says */
static void sums_path(struct kunit *test, struct run *r, const char *path, bool on,
		      u32 rec_word)
{
	struct file *f = calloc(2, sizeof(*f));
	struct sums *x = calloc(1, sizeof(*x));
	struct refs_volume *vol;
	struct data_row d;

	KUNIT_ASSERT_TRUE(test, f && x);
	rows_of(test, r->s, path, &f[0], &f[1]);
	KUNIT_EXPECT_EQ(test, refs_le32(f->rec + 0x14), rec_word);
	KUNIT_EXPECT_EQ(test, !!(refs_le32(f->rec + SI + SI_ATTR) & ATTR_INTEG), on);
	KUNIT_ASSERT_EQ(test, refs_volume_open(r->s->ov, NULL, &vol), 0);
	KUNIT_ASSERT_TRUE(test, data_row(vol, f, &d));
	KUNIT_EXPECT_EQ(test, refs_le32(d.val + 0x14), on ? SUM_ROOT : 2U);
	refs_volume_close(vol);
	if (on) {
		sums_now(test, r->s->ov, f, &f[1], x);
		KUNIT_EXPECT_EQ(test, x->n, (u32)((f[1].sum.size + CS - 1) / CS));
	}
	free(x);
	free(f);
}

/*
 * What is made in a folder with integrity has it too, two levels deep, and its
 * own record stays as it is but for its times and the next number; what moves in
 * or out keeps what it has (EXP-912, EXP-913 s1 and s4)
 */
static void w1x_sums_folder(struct kunit *test)
{
	struct file *f = calloc(4, sizeof(*f));
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	KUNIT_ASSERT_NOT_NULL(test, f);
	refs_wver_test_old = true;
	nv = safe_vols(test, v);
	for (i = 0; i < nv; i++) {
		char on[128], off[128], a[160], b[200], c[240], p[300], q[300];
		struct refs_volume *vol;
		struct run r;

		run_start(test, &r, v[i].dev);
		if (!sums_dir(&r, true, on, sizeof(on))) {
			run_stop(test, &r);
			continue;
		}
		if (!sums_dir(&r, false, off, sizeof(off)))
			off[0] = 0;
		folder_rows(test, r.s, on, &f[0], &f[1]);
		snprintf(a, sizeof(a), "%s/sf a", on);
		snprintf(b, sizeof(b), "%s/sf b", a);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, b), 0);
		run_commit(test, &r);
		mkdir_is(test, &r, b, dir_of(test, r.s, b));
		KUNIT_ASSERT_EQ(test, refs_volume_open(r.s->ov, NULL, &vol), 0);
		KUNIT_EXPECT_EQ(test, root_word(test, vol, dir_of(test, r.s, on)), SUM_ROOT);
		KUNIT_EXPECT_EQ(test, root_word(test, vol, dir_of(test, r.s, a)), SUM_ROOT);
		KUNIT_EXPECT_EQ(test, root_word(test, vol, dir_of(test, r.s, b)), SUM_ROOT);
		refs_volume_close(vol);

		/* empty, a part of a cluster, three rows, and more later */
		for (k = 0; k < 4; k++) {
			static const u32 size[] = { 0, 100, 150000, 5 };

			snprintf(p, sizeof(p), "%s/new %u", k & 1 ? b : on, k);
			do_create(test, &r, p, size[k]);
		}
		run_commit(test, &r);
		for (k = 0; k < 4; k++) {
			snprintf(p, sizeof(p), "%s/new %u", k & 1 ? b : on, k);
			sums_path(test, &r, p, true, SUM_ROOT);
			do_append(test, &r, p, 70000 * k + 1);
		}
		run_commit(test, &r);
		for (k = 0; k < 4; k++) {
			snprintf(p, sizeof(p), "%s/new %u", k & 1 ? b : on, k);
			sums_path(test, &r, p, true, SUM_ROOT);
		}
		/* the folder's record: times and the next number, no word */
		folder_rows(test, r.s, on, &f[2], &f[3]);
		KUNIT_EXPECT_EQ(test, refs_le32(f[3].rec + 0x14), 2U);
		KUNIT_ASSERT_EQ(test, f[1].len, f[3].len);
		memcpy(f[1].rec + SI, f[3].rec + SI, 0x20);
		KUNIT_EXPECT_EQ(test, refs_le64(f[3].rec + SI + 0x68),
				refs_le64(f[1].rec + SI + 0x68) + 2);
		memcpy(f[1].rec + SI + 0x68, f[3].rec + SI + 0x68, 8);
		KUNIT_EXPECT_TRUE(test, !memcmp(f[1].rec, f[3].rec, f[1].len));

		/* out: it keeps its checksums, and new data gets them */
		snprintf(p, sizeof(p), "%s/new 2", on);
		snprintf(q, sizeof(q), "%s/sf out", off);
		do_move(test, &r, p, q);
		run_commit(test, &r);
		sums_path(test, &r, q, true, SUM_ROOT);
		do_append(test, &r, q, 66000);
		run_commit(test, &r);
		sums_path(test, &r, q, true, SUM_ROOT);
		/* in: a plain file stays plain */
		snprintf(p, sizeof(p), "%s/sf plain", off);
		snprintf(q, sizeof(q), "%s/sf in", b);
		do_create(test, &r, p, 1000);
		do_move(test, &r, p, q);
		do_append(test, &r, q, 70000);
		run_commit(test, &r);
		sums_path(test, &r, q, false, 2);
		/* folders alike: what is made in them follows them */
		snprintf(c, sizeof(c), "%s/sf moved", off);
		do_move(test, &r, b, c);
		snprintf(p, sizeof(p), "%s/later", c);
		do_create(test, &r, p, 10);
		snprintf(q, sizeof(q), "%s/sf dull", off);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, q), 0);
		snprintf(b, sizeof(b), "%s/dull", a);
		do_move(test, &r, q, b);
		snprintf(q, sizeof(q), "%s/dull/later", a);
		do_create(test, &r, q, 10);
		run_commit(test, &r);
		sums_path(test, &r, p, true, SUM_ROOT);
		sums_path(test, &r, q, false, 2);
		/* and all of it goes */
		do_delete(test, &r, p);
		do_delete(test, &r, q);
		for (k = 0; k < 4; k++) {
			snprintf(p, sizeof(p), k & 1 ? "%s/new %u" : k ? "%s/sf out" :
				 "%s/new 0", k & 1 ? c : k ? off : on, k);
			do_delete(test, &r, p);
		}
		snprintf(p, sizeof(p), "%s/sf in", c);
		do_delete(test, &r, p);
		run_commit(test, &r);
		do_rmdir(test, &r, b);
		do_rmdir(test, &r, a);
		run_commit(test, &r);
		printf("        # %s: %u operations in \"%s\" and \"%s\"\n", v[i].name,
		       r.ops, on, off);
		run_stop(test, &r);
	}
	free(f);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* The same cut at every write */
static void w1x_sums_folder_cuts(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k, states = 0;

	refs_wver_test_old = true;
	nv = safe_vols(test, v);
	for (i = 0; i < nv; i++) {
		char on[128], a[160], p[300], q[300];
		struct snaps l = {};
		struct look first;
		struct run r;

		look_at(test, v[i].dev, &first);
		run_start(test, &r, v[i].dev);
		if (!sums_dir(&r, true, on, sizeof(on)) ||
		    (!v[i].built && entries(first.text) > 40)) {
			run_stop(test, &r);
			free(first.text);
			continue;
		}
		l.text[l.n++] = first.text;
		snprintf(a, sizeof(a), "%s/sf a", on);
		KUNIT_ASSERT_EQ(test, do_mkdir(&r, a), 0);
		snap(test, r.s, &l);
		for (k = 0; k < 3; k++) {
			snprintf(p, sizeof(p), "%s/new %u", a, k);
			do_create(test, &r, p, 65000 * k);
			do_append(test, &r, p, 1000);
			if (k)
				snap(test, r.s, &l);
		}
		snprintf(q, sizeof(q), "/sf %u", i);
		do_move(test, &r, p, q);
		do_append(test, &r, q, 9);
		snap(test, r.s, &l);
		do_move(test, &r, a, "/sf dir");
		snap(test, r.s, &l);
		do_delete(test, &r, q);
		do_delete(test, &r, "/sf dir/new 1");
		snap(test, r.s, &l);
		KUNIT_ASSERT_EQ(test, ws_finish(r.s), 0);
		states += cuts_ok(test, r.s, v[i].dev, &l);
		snaps_put(&l);
		tree_put(&r.t);
		ws_free(r.s);
		free(r.s);
	}
	printf("        # %u states\n", states);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- the change journal (slice 8) ---- */

#define JDIR		0x520
#define JSIZE		0x2000000U
#define SI_USN		0x50	/* F-V1X-046 (a) */
#define SI_JOURNAL	0x58

#define UN_NEW		REFS_USN_FILE_CREATE
#define UN_EXT		REFS_USN_DATA_EXTEND
#define UN_OVER		REFS_USN_DATA_OVERWRITE
#define UN_TRUNC	REFS_USN_DATA_TRUNC
#define UN_DEL		REFS_USN_FILE_DELETE
#define UN_OLD		REFS_USN_RENAME_OLD
#define UN_NAME		REFS_USN_RENAME_NEW
#define UN_INFO		REFS_USN_BASIC_INFO
#define UN_CLOSE	REFS_USN_CLOSE

/* One record a step has to give; the parent is a folder: number 0 */
struct jrec {
	const char *name;
	u32 reason;
	u32 attr;
	u64 dir, number;	/* the file's ID, in 1.x's order */
	u64 parent;
};

/* What the journal has to hold: every record so far, in order */
struct jlog {
	struct refs_wusn_q *q;	/* the last one looked at of the open transaction */
	u64 commits;
	u32 n;
	struct jseen {
		u8 enc[64 + 512];
		u32 len;
		u64 usn;
	} *seen;
};

#define JSEEN_MAX	4096

static bool ascii_is(const u8 *n16, u16 units, const char *name)
{
	u16 i;

	for (i = 0; i < units && name[i]; i++)
		if (refs_le16(n16 + 2 * i) != (u8)name[i])
			return false;
	return i == units && !name[i];
}

/* The records queued since the last call are @want; they go into @l */
static void heard(struct kunit *test, struct ws *s, struct jlog *l,
		  const struct jrec *want, u32 n)
{
	const struct refs_wusn *j = s->w.usn;
	struct refs_wusn_q *q;
	u32 i = 0;

	if (l->commits != s->w.commits)
		l->q = NULL;
	l->commits = s->w.commits;
	for (q = l->q ? l->q->next : j->head; q; q = q->next, i++) {
		struct jseen *e = &l->seen[l->n++];

		KUNIT_ASSERT_TRUE(test, l->n < JSEEN_MAX);
		l->q = q;
		e->usn = q->usn;
		e->len = refs_wusn_rec_len(q->ent.name_units);
		KUNIT_ASSERT_TRUE(test, e->len <= sizeof(e->enc));
		KUNIT_ASSERT_TRUE(test, refs_wusn_rec_encode(&q->ent, q->usn, q->reason,
							     e->enc, e->len) > 0);
		if (i >= n)
			continue;
		KUNIT_EXPECT_TRUE(test, ascii_is(q->ent.name, q->ent.name_units,
						 want[i].name));
		KUNIT_EXPECT_EQ(test, q->reason, want[i].reason);
		KUNIT_EXPECT_EQ(test, q->ent.attributes, want[i].attr);
		KUNIT_EXPECT_EQ(test, q->ent.file[0], want[i].dir);
		KUNIT_EXPECT_EQ(test, q->ent.file[1], want[i].number);
		KUNIT_EXPECT_EQ(test, q->ent.parent[0], want[i].parent);
		KUNIT_EXPECT_EQ(test, q->ent.parent[1], 0);
	}
	KUNIT_EXPECT_EQ(test, i, n);
}

/* The row of the journal's file on @dev: record, attribute 0xF0 and extents */
static void jrow(struct kunit *test, struct refs_dev *dev, struct file *f)
{
	struct refs_volume *vol;
	struct refs_dev *view;
	struct file want;

	name_row(&want, JDIR, "Change Journal", 1);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	memset(f, 0, sizeof(*f));
	row_now(test, vol, JDIR, &want, f);
	refs_volume_close(vol);
	refs_dev_put(view);
}

struct jcount {
	const struct jlog *l;
	u32 n;		/* records read */
	u32 hit;	/* of @l, byte for byte */
	u32 at;		/* the next of @l */
	u64 last;	/* the last USN */
};

static int jcount_cb(void *ctx, const struct refs_usn_rec *rec)
{
	struct jcount *c = ctx;
	const struct jseen *e = &c->l->seen[c->at];

	c->n++;
	c->last = rec->usn;
	if (c->at < c->l->n && e->usn == rec->usn) {
		/* the parsed record's name points into the whole one */
		c->hit += rec->len == e->len &&
			  !memcmp(rec->name - refs_le16(e->enc + 0x4A), e->enc,
				  e->len);
		c->at++;
	}
	return 0;
}

/*
 * The journal on @dev, after a clean unmount: its state is @st, every record
 * of @l since the USN @from is there, and nothing between them cannot be read
 */
static void jread(struct kunit *test, struct refs_dev *dev, const u64 st[4],
		  const struct jlog *l, u64 from, u32 *n)
{
	struct jcount c = { .l = l };
	struct refs_volume *vol;
	struct refs_dev *view;
	struct refs_usn_seg seg[2];
	struct file f;
	u8 *buf = malloc(JSIZE);
	u32 i, k, nseg, want;
	u64 next;

	KUNIT_ASSERT_NOT_NULL(test, buf);
	jrow(test, dev, &f);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	KUNIT_EXPECT_TRUE(test, vol->ck.have_usn);
	for (i = 0; i < 4; i++)
		KUNIT_EXPECT_EQ(test, vol->ck.usn[i], st[i]);
	content(test, vol, &f, buf, JSIZE);
	while (c.at < l->n && l->seen[c.at].usn < from)
		c.at++;
	want = l->n - c.at;
	KUNIT_ASSERT_EQ(test, refs_usn_segments(vol->ck.usn, JSIZE, seg, &nseg), 0);
	for (k = 0; k < nseg; k++)
		KUNIT_EXPECT_EQ(test, refs_usn_iter(buf + seg[k].off,
						    seg[k].stop - seg[k].off,
						    seg[k].off + seg[k].delta,
						    seg[k].stop + seg[k].delta,
						    jcount_cb, &c, &next), 0);
	KUNIT_EXPECT_EQ(test, c.hit, want);
	*n = c.n;
	refs_volume_close(vol);
	refs_dev_put(view);
	free(buf);
}

/* SI +0x50 and +0x58 of row @name (@sub) in @dir: the record @l ends with */
static void si_says(struct kunit *test, struct ws *s, u64 dir, const char *name,
		    const struct jlog *l)
{
	struct file want, is;
	struct refs_volume *vol;
	struct refs_dev *view;

	if (name)
		name_row(&want, dir, name, 1);
	else
		own_key(&want, dir);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	row_now(test, vol, dir, &want, &is);
	KUNIT_EXPECT_EQ(test, refs_le64(is.rec + SI + SI_USN), l->seen[l->n - 1].usn);
	KUNIT_EXPECT_EQ(test, refs_le64(is.rec + SI + SI_JOURNAL),
			s->w.usn->journal_id);
	refs_volume_close(vol);
	refs_dev_put(view);
}

/* Records until Next is @until, more than a commit may queue at once */
static void jfill(struct kunit *test, struct ws *s, const char *path, u64 until)
{
	struct ws_op at = { .kind = WS_ATTRIB, .path = path, .via = -1 };
	u8 name[510];
	struct refs_wusn_ent ent = { .name = name, .name_units = 255,
				     .attributes = 0x20 };
	struct refs_wusn *j = s->w.usn;
	u32 i, k;

	for (i = 0; i < 255; i++)
		refs_put_le16(name + 2 * i, 'a' + i % 26);
	for (k = 0; j->next < until; k++) {
		/* a change of its own, for the commit */
		at.a = k % 2 ? 0x20 : 0x22;
		KUNIT_ASSERT_EQ(test, ws_do(s, &at), 0);
		while (!refs_wusn_want_commit(j) && j->next < until)
			KUNIT_ASSERT_EQ(test, refs_wusn_queue(j, &ent, UN_OVER), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	}
}

static int jdo(struct ws *s, enum ws_kind kind, const char *path, u64 a, u64 b)
{
	const struct ws_op op = { .kind = kind, .path = path, .a = a, .b = b,
				  .seed = "1", .via = -1 };

	/* the built volumes are smaller than what Windows holds back */
	if (s->w.al1->nblocks <= RB_V1X_BLOCKS)
		s->w.al1->keep = 0;
	return ws_do(s, &op);
}

#define JOP(kind, path, a, b)	KUNIT_ASSERT_EQ(test, jdo(s, kind, path, a, b), 0)
#define HEARD(...) do {							\
	const struct jrec w_[] = { __VA_ARGS__ };			\
	heard(test, s, l, w_, ARRAY_SIZE(w_));				\
} while (0)

/*
 * A folder that gets a new name and a new parent in one step, and rmdir of the
 * folder above one that is kept for a file (F-V1X-053): each has its own record,
 * the kept folder has none when it goes with that file
 */
static void j_folders(struct kunit *test, struct ws *s, struct jlog *l, u64 a)
{
	u64 m, up, low;

	JOP(WS_MKDIR, "/ja/m1", 0, 0);
	m = dir_of(test, s, "/ja/m1");
	HEARD({ "m1", UN_NEW, 0x10, m, 0, a },
	      { "m1", UN_NEW | UN_CLOSE, 0x10, m, 0, a });
	KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/m1", "/m two", NOW), 0);
	HEARD({ "m1", UN_OLD, 0x10, m, 0, a }, { "m two", UN_NAME, 0x10, m, 0, 0x600 },
	      { "m two", UN_NAME | UN_CLOSE, 0x10, m, 0, 0x600 });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	si_says(test, s, m, NULL, l);
	JOP(WS_RMDIR, "/m two", 0, 0);
	HEARD({ "m two", UN_DEL | UN_CLOSE, 0x10, m, 0, 0x600 });

	JOP(WS_MKDIR, "/ja/up", 0, 0);
	up = dir_of(test, s, "/ja/up");
	HEARD({ "up", UN_NEW, 0x10, up, 0, a },
	      { "up", UN_NEW | UN_CLOSE, 0x10, up, 0, a });
	JOP(WS_MKDIR, "/ja/up/low", 0, 0);
	low = dir_of(test, s, "/ja/up/low");
	HEARD({ "low", UN_NEW, 0x10, low, 0, up },
	      { "low", UN_NEW | UN_CLOSE, 0x10, low, 0, up });
	JOP(WS_CREATE, "/ja/up/low/w", 0, 0);
	HEARD({ "w", UN_NEW, 0x20, low, 1, low },
	      { "w", UN_NEW | UN_CLOSE, 0x20, low, 1, low });
	KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/up/low/w", "/ja/w", NOW), 0);
	HEARD({ "w", UN_OLD, 0x20, low, 1, low }, { "w", UN_NAME, 0x20, low, 1, a },
	      { "w", UN_NAME | UN_CLOSE, 0x20, low, 1, a });
	JOP(WS_RMDIR, "/ja/up/low", 0, 0);
	HEARD({ "low", UN_DEL | UN_CLOSE, 0x10, low, 0, up });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	JOP(WS_RMDIR, "/ja/up", 0, 0);
	HEARD({ "up", UN_DEL | UN_CLOSE, 0x10, up, 0, a });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	JOP(WS_DELETE, "/ja/w", 0, 0);
	HEARD({ "w", UN_DEL | UN_CLOSE, 0x20, low, 1, a });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);

	/* over an empty folder: that one goes first, as by rmdir */
	JOP(WS_MKDIR, "/ja/e1", 0, 0);
	m = dir_of(test, s, "/ja/e1");
	HEARD({ "e1", UN_NEW, 0x10, m, 0, a },
	      { "e1", UN_NEW | UN_CLOSE, 0x10, m, 0, a });
	JOP(WS_MKDIR, "/ja/e2", 0, 0);
	up = dir_of(test, s, "/ja/e2");
	HEARD({ "e2", UN_NEW, 0x10, up, 0, a },
	      { "e2", UN_NEW | UN_CLOSE, 0x10, up, 0, a });
	JOP(WS_MKDIR, "/e3", 0, 0);
	low = dir_of(test, s, "/e3");
	HEARD({ "e3", UN_NEW, 0x10, low, 0, 0x600 },
	      { "e3", UN_NEW | UN_CLOSE, 0x10, low, 0, 0x600 });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/e1", "/ja/e2", NOW), 0);
	HEARD({ "e2", UN_DEL | UN_CLOSE, 0x10, up, 0, a },
	      { "e1", UN_OLD, 0x10, m, 0, a }, { "e2", UN_NAME, 0x10, m, 0, a },
	      { "e2", UN_NAME | UN_CLOSE, 0x10, m, 0, a });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	si_says(test, s, m, NULL, l);
	KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/e2", "/e3", NOW), 0);
	HEARD({ "e3", UN_DEL | UN_CLOSE, 0x10, low, 0, 0x600 },
	      { "e2", UN_OLD, 0x10, m, 0, a }, { "e3", UN_NAME, 0x10, m, 0, 0x600 },
	      { "e3", UN_NAME | UN_CLOSE, 0x10, m, 0, 0x600 });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	si_says(test, s, m, NULL, l);
	JOP(WS_RMDIR, "/e3", 0, 0);
	HEARD({ "e3", UN_DEL | UN_CLOSE, 0x10, m, 0, 0x600 });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
}

/*
 * The sparse flag, holes and writes into them, on the new file number 4 of /ja
 * (@a): the records of EXP-912 and EXP-913, sp/sf1 and sp/sf2
 */
static void j_holes(struct kunit *test, struct ws *s, struct jlog *l, u64 a)
{
	const u32 sp = 0x20 | ATTR_SPARSE;
	struct file *f = calloc(1, sizeof(*f));
	u64 y;

	KUNIT_ASSERT_NOT_NULL(test, f);
	name_row(f, a, "f5", 1);
	JOP(WS_CREATE, "/ja/f5", 200000, 0);
	HEARD({ "f5", UN_NEW, 0x20, a, 4, a },
	      { "f5", UN_NEW | UN_EXT, 0x20, a, 4, a },
	      { "f5", UN_NEW | UN_EXT | UN_CLOSE, 0x20, a, 4, a });
	/* zeros over less than a cluster: no hole, no flag */
	KUNIT_ASSERT_EQ(test, punch_at(s, f, 10, 1000, NOW), 0);
	HEARD({ "f5", UN_OVER, 0x20, a, 4, a },
	      { "f5", UN_OVER | UN_CLOSE, 0x20, a, 4, a });
	/* the flag alone; again: nothing */
	KUNIT_ASSERT_EQ(test, flag_at(s, f, true, NOW), 0);
	HEARD({ "f5", UN_INFO, sp, a, 4, a },
	      { "f5", UN_INFO | UN_CLOSE, sp, a, 4, a });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	si_says(test, s, a, "f5", l);
	y = s->w.usn->next;
	KUNIT_ASSERT_EQ(test, flag_at(s, f, true, NOW), 0);
	KUNIT_ASSERT_EQ(test, punch_at(s, f, 200000, CS, NOW), 0);
	KUNIT_EXPECT_EQ(test, s->w.usn->next, y);
	/* a hole, bytes in it, bytes behind the end */
	KUNIT_ASSERT_EQ(test, punch_at(s, f, CS, CS, NOW), 0);
	HEARD({ "f5", UN_OVER, sp, a, 4, a },
	      { "f5", UN_OVER | UN_CLOSE, sp, a, 4, a });
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	si_says(test, s, a, "f5", l);
	JOP(WS_WRITE, "/ja/f5", CS + 5, 10);
	HEARD({ "f5", UN_OVER, sp, a, 4, a },
	      { "f5", UN_OVER | UN_CLOSE, sp, a, 4, a });
	JOP(WS_WRITE, "/ja/f5", 199999, 10);
	HEARD({ "f5", UN_OVER | UN_EXT, sp, a, 4, a },
	      { "f5", UN_OVER | UN_EXT | UN_CLOSE, sp, a, 4, a });
	JOP(WS_TRUNC, "/ja/f5", 1000000, 0);
	HEARD({ "f5", UN_EXT, sp, a, 4, a },
	      { "f5", UN_EXT | UN_CLOSE, sp, a, 4, a });
	/* plain again, on 1.2; a hole in a plain file is both changes */
	y = s->w.usn->next;
	if (is_12(s)) {
		KUNIT_ASSERT_EQ(test, flag_at(s, f, false, NOW), 0);
		HEARD({ "f5", UN_INFO, 0x20, a, 4, a },
		      { "f5", UN_INFO | UN_CLOSE, 0x20, a, 4, a });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_ASSERT_EQ(test, punch_at(s, f, 0, CS, NOW), 0);
		HEARD({ "f5", UN_INFO, sp, a, 4, a },
		      { "f5", UN_INFO | UN_CLOSE, sp, a, 4, a },
		      { "f5", UN_OVER, sp, a, 4, a },
		      { "f5", UN_OVER | UN_CLOSE, sp, a, 4, a });
	} else {
		KUNIT_EXPECT_EQ(test, flag_at(s, f, false, NOW), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, s->w.usn->next, y);
	}
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	si_says(test, s, a, "f5", l);
	JOP(WS_DELETE, "/ja/f5", 0, 0);
	HEARD({ "f5", UN_DEL | UN_CLOSE, sp, a, 4, a });
	free(f);
}

/* A commit; the last record heard and these two times are in the record of @name */
static void j_said(struct kunit *test, struct ws *s, const struct jlog *l, u64 dir,
		   const char *name, u64 wrote, u64 changed)
{
	struct file *want = calloc(1, sizeof(*want)), *is = calloc(1, sizeof(*is));
	struct refs_volume *vol;
	struct refs_dev *view;

	KUNIT_ASSERT_TRUE(test, want && is);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	si_says(test, s, dir, name, l);
	name_row(want, dir, name, 1);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	row_now(test, vol, dir, want, is);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + SI_WRITE), wrote);
	KUNIT_EXPECT_EQ(test, refs_le64(is->rec + SI + 0x10), changed);
	refs_volume_close(vol);
	refs_dev_put(view);
	free(want);
	free(is);
}

/*
 * Named streams on 1.2: new ones have the records of EXP-912 s5, st/one, a
 * rewrite and a delete those of EXP-929 s2 (F-V1X-063): one written as a whole
 * is one opened with CREATE_ALWAYS
 */
static void j_streams(struct kunit *test, struct ws *s, struct jlog *l, u64 a)
{
	const u32 sc = REFS_USN_STREAM_CHANGE, ne = REFS_USN_NAMED_DATA_EXTEND,
		  nt = REFS_USN_NAMED_DATA_TRUNC;
	struct file *f = calloc(1, sizeof(*f));
	u8 *b = calloc(1, 40000), *big = calloc(1, STREAM_MAX + 1);
	const u8 *x = (const u8 *)"x\0", *e = (const u8 *)"e\0";
	u64 y;
	u32 k;

	KUNIT_ASSERT_TRUE(test, f && b && big);
	name_row(f, a, "f6", 1);
	JOP(WS_CREATE, "/ja/f6", 0, 0);
	HEARD({ "f6", UN_NEW, 0x20, a, 5, a },
	      { "f6", UN_NEW | UN_CLOSE, 0x20, a, 5, a });
	if (is_12(s)) {
		KUNIT_ASSERT_EQ(test, stream_at(s, f, x, 1, b, 40000, NOW), 0);
		HEARD({ "f6", sc, 0x20, a, 5, a }, { "f6", sc | ne, 0x20, a, 5, a },
		      { "f6", sc | ne | UN_CLOSE, 0x20, a, 5, a });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, a, "f6", l);
		KUNIT_ASSERT_EQ(test, stream_at(s, f, e, 1, b, 0, NOW), 0);
		HEARD({ "f6", sc, 0x20, a, 5, a },
		      { "f6", sc | UN_CLOSE, 0x20, a, 5, a });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, a, "f6", l);
		/* bytes over it, also over one without */
		for (k = 0; k < 2; k++) {
			KUNIT_ASSERT_EQ(test, stream_at(s, f, k ? e : x, 1, b, 5 + 3000 * k,
							NOW + 1 + k), 0);
			HEARD({ "f6", nt, 0x20, a, 5, a }, { "f6", nt | ne, 0x20, a, 5, a },
			      { "f6", nt | ne | UN_CLOSE, 0x20, a, 5, a });
			j_said(test, s, l, a, "f6", NOW + 1 + k, NOW + 1 + k);
		}
		/* to no data; once more: the times alone */
		KUNIT_ASSERT_EQ(test, stream_at(s, f, x, 1, b, 0, NOW + 3), 0);
		HEARD({ "f6", nt, 0x20, a, 5, a },
		      { "f6", nt | UN_CLOSE, 0x20, a, 5, a });
		j_said(test, s, l, a, "f6", NOW + 3, NOW + 3);
		y = s->w.usn->next;
		KUNIT_ASSERT_EQ(test, stream_at(s, f, x, 1, b, 0, NOW + 4), 0);
		KUNIT_EXPECT_EQ(test, s->w.usn->next, y);
		j_said(test, s, l, a, "f6", NOW + 4, NOW + 4);
		/* what is refused leaves no record, where Windows has two */
		KUNIT_EXPECT_EQ(test, stream_at(s, f, e, 1, big, STREAM_MAX + 1, NOW),
				-EFBIG);
		KUNIT_EXPECT_EQ(test, unstream_at(s, f, (const u8 *)"n\0", 1, NOW),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, s->w.usn->next, y);
		KUNIT_EXPECT_FALSE(test, s->w.changed);
		/* gone, with data and without: the change time alone */
		for (k = 0; k < 2; k++) {
			KUNIT_ASSERT_EQ(test, unstream_at(s, f, k ? x : e, 1, NOW + 5 + k),
					0);
			HEARD({ "f6", sc, 0x20, a, 5, a },
			      { "f6", sc | UN_CLOSE, 0x20, a, 5, a });
			j_said(test, s, l, a, "f6", NOW + 4, NOW + 5 + k);
		}
	} else {
		KUNIT_EXPECT_EQ(test, stream_at(s, f, x, 1, b, 5, NOW), -EOPNOTSUPP);
	}
	JOP(WS_DELETE, "/ja/f6", 0, 0);
	HEARD({ "f6", UN_DEL | UN_CLOSE, 0x20, a, 5, a });
	free(big);
	free(b);
	free(f);
}

/*
 * Every change against the records Windows writes for it (F-V1X-048 (c),
 * EXP-910 and EXP-912), and the journal itself across two wraps: the four
 * words of the checkpoint, the records, and its record, attribute 0xF0 and
 * extents as they were (F-V1X-054 (a))
 */
static void w1x_journal(struct kunit *test)
{
	struct jlog *l = calloc(1, sizeof(*l));
	struct file *was = calloc(2, sizeof(*was));
	struct vol v[MAX_VOLS];
	u32 nv, i, done = 0;

	KUNIT_ASSERT_TRUE(test, l && was);
	l->seen = calloc(JSEEN_MAX, sizeof(*l->seen));
	KUNIT_ASSERT_NOT_NULL(test, l->seen);
	refs_wver_test_old = true;
	nv = vols_j(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		const u64 root = 0x600;
		u64 a, b, x, y, from, st[4];
		struct look before, after;
		char lng[260];
		u32 n;

		KUNIT_ASSERT_NOT_NULL(test, s);
		start(test, s, v[i].dev);
		if (!s->w.usn) {
			ws_free(s);
			free(s);
			continue;
		}
		done++;
		look_at(test, v[i].dev, &before);
		jrow(test, v[i].dev, &was[0]);
		s->content = ws_lab_bytes;
		memset(l->seen, 0, JSEEN_MAX * sizeof(*l->seen));
		l->n = 0;
		l->q = NULL;
		l->commits = s->w.commits;
		from = s->w.usn->next;

		/* folders, also one whose record's rows are in a page */
		JOP(WS_MKDIR, "/ja", 0, 0);
		a = dir_of(test, s, "/ja");
		HEARD({ "ja", UN_NEW, 0x10, a, 0, root },
		      { "ja", UN_NEW | UN_CLOSE, 0x10, a, 0, root });
		JOP(WS_MKDIR, "/ja/jb", 0, 0);
		b = dir_of(test, s, "/ja/jb");
		HEARD({ "jb", UN_NEW, 0x10, b, 0, a },
		      { "jb", UN_NEW | UN_CLOSE, 0x10, b, 0, a });
		memset(lng, 'l', sizeof(lng));
		lng[0] = '/';
		lng[201] = 0;
		JOP(WS_MKDIR, lng, 0, 0);
		x = dir_of(test, s, lng);
		HEARD({ lng + 1, UN_NEW, 0x10, x, 0, root },
		      { lng + 1, UN_NEW | UN_CLOSE, 0x10, x, 0, root });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, x, NULL, l);

		/* a file: made, written, cut, its attributes */
		JOP(WS_CREATE, "/ja/f1", 10, 0);
		HEARD({ "f1", UN_NEW, 0x20, a, 1, a },
		      { "f1", UN_NEW | UN_EXT, 0x20, a, 1, a },
		      { "f1", UN_NEW | UN_EXT | UN_CLOSE, 0x20, a, 1, a });
		JOP(WS_CREATE, "/ja/f2", 0, 0);
		HEARD({ "f2", UN_NEW, 0x20, a, 2, a },
		      { "f2", UN_NEW | UN_CLOSE, 0x20, a, 2, a });
		JOP(WS_APPEND, "/ja/f1", 70000, 0);
		HEARD({ "f1", UN_EXT, 0x20, a, 1, a },
		      { "f1", UN_EXT | UN_CLOSE, 0x20, a, 1, a });
		JOP(WS_WRITE, "/ja/f1", 5, 10);
		HEARD({ "f1", UN_OVER, 0x20, a, 1, a },
		      { "f1", UN_OVER | UN_CLOSE, 0x20, a, 1, a });
		JOP(WS_TRUNC, "/ja/f1", 100, 0);
		HEARD({ "f1", UN_TRUNC, 0x20, a, 1, a },
		      { "f1", UN_TRUNC | UN_CLOSE, 0x20, a, 1, a });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, a, "f1", l);
		JOP(WS_ATTRIB, "/ja/f1", 0x22, 0);
		HEARD({ "f1", UN_INFO, 0x22, a, 1, a },
		      { "f1", UN_INFO | UN_CLOSE, 0x22, a, 1, a });
		JOP(WS_SETTIME, "/ja/jb", 1700000000000000000ULL, 1700000000000000000ULL);
		HEARD({ "jb", UN_INFO, 0x10, b, 0, a },
		      { "jb", UN_INFO | UN_CLOSE, 0x10, b, 0, a });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, b, NULL, l);

		/* names: a file keeps its first ID wherever it goes */
		KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/f1", "/ja/f3", NOW), 0);
		HEARD({ "f1", UN_OLD, 0x22, a, 1, a }, { "f3", UN_NAME, 0x22, a, 1, a },
		      { "f3", UN_NAME | UN_CLOSE, 0x22, a, 1, a });
		KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/f3", "/ja/jb/f3", NOW), 0);
		HEARD({ "f3", UN_OLD, 0x22, a, 1, a }, { "f3", UN_NAME, 0x22, a, 1, b },
		      { "f3", UN_NAME | UN_CLOSE, 0x22, a, 1, b });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, b, "f3", l);
		JOP(WS_APPEND, "/ja/jb/f3", 1, 0);
		HEARD({ "f3", UN_EXT, 0x22, a, 1, b },
		      { "f3", UN_EXT | UN_CLOSE, 0x22, a, 1, b });
		/* over another: that one's delete first */
		KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/f2", "/ja/jb/f3", NOW), 0);
		HEARD({ "f3", UN_DEL | UN_CLOSE, 0x22, a, 1, b },
		      { "f2", UN_OLD, 0x20, a, 2, a }, { "f3", UN_NAME, 0x20, a, 2, b },
		      { "f3", UN_NAME | UN_CLOSE, 0x20, a, 2, b });
		KUNIT_ASSERT_EQ(test, core_move(test, s, "/ja/jb", "/jb", NOW), 0);
		HEARD({ "jb", UN_OLD, 0x10, b, 0, a }, { "jb", UN_NAME, 0x10, b, 0, root },
		      { "jb", UN_NAME | UN_CLOSE, 0x10, b, 0, root });
		KUNIT_ASSERT_EQ(test, core_move(test, s, "/jb", "/jc", NOW), 0);
		HEARD({ "jb", UN_OLD, 0x10, b, 0, root }, { "jc", UN_NAME, 0x10, b, 0, root },
		      { "jc", UN_NAME | UN_CLOSE, 0x10, b, 0, root });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, b, NULL, l);

		/* what is refused or changes nothing leaves no record */
		y = s->w.usn->next;
		KUNIT_EXPECT_EQ(test, jdo(s, WS_MKDIR, "/ja", 0, 0), -EEXIST);
		KUNIT_EXPECT_EQ(test, jdo(s, WS_CREATE, "/jc", 0, 0), -EEXIST);
		KUNIT_EXPECT_EQ(test, jdo(s, WS_RMDIR, "/jc", 0, 0), -ENOTEMPTY);
		KUNIT_EXPECT_EQ(test, jdo(s, WS_DELETE, "/jc/f9", 0, 0), -ENOENT);
		KUNIT_EXPECT_EQ(test, core_move(test, s, "/jc/f3", "/ja", NOW), -EISDIR);
		JOP(WS_TRUNC, "/jc/f3", 0, 0);
		KUNIT_EXPECT_EQ(test, s->w.usn->next, y);

		/* gone: the file with the ID of its first folder */
		JOP(WS_DELETE, "/jc/f3", 0, 0);
		HEARD({ "f3", UN_DEL | UN_CLOSE, 0x20, a, 2, b });
		JOP(WS_RMDIR, "/jc", 0, 0);
		HEARD({ "jc", UN_DEL | UN_CLOSE, 0x10, b, 0, root });
		JOP(WS_RMDIR, lng, 0, 0);
		HEARD({ lng + 1, UN_DEL | UN_CLOSE, 0x10, x, 0, root });
		JOP(WS_CREATE, "/ja/f4", 0, 0);
		HEARD({ "f4", UN_NEW, 0x20, a, 3, a },
		      { "f4", UN_NEW | UN_CLOSE, 0x20, a, 3, a });
		j_folders(test, s, l, a);
		j_holes(test, s, l, a);
		j_streams(test, s, l, a);

		refs_wusn_payload(s->w.usn, st);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		KUNIT_EXPECT_GT(test, s->w.commits, 0);
		st[1] = l->seen[l->n - 1].usn + l->seen[l->n - 1].len;
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		free(after.text);
		jread(test, s->ov, st, l, from, &n);
		jrow(test, s->ov, &was[1]);
		KUNIT_EXPECT_TRUE(test, !memcmp(&was[0], &was[1], sizeof(was[0])));

		/* the next session goes on, over the end of the stream, twice */
		{
			struct ws *t = calloc(1, sizeof(*t));
			struct jlog *k = l;

			KUNIT_ASSERT_NOT_NULL(test, t);
			start(test, t, s->ov);
			KUNIT_ASSERT_NOT_NULL(test, t->w.usn);
			t->content = ws_lab_bytes;
			KUNIT_EXPECT_EQ(test, t->w.usn->next, st[1]);
			y = t->w.usn->w;
			jfill(test, t, "/ja/f4", (y / JSIZE + 2) * JSIZE + 0x123456);
			k->n = 0;
			k->q = NULL;
			k->commits = t->w.commits;
			from = t->w.usn->next;
			KUNIT_ASSERT_EQ(test, jdo(t, WS_APPEND, "/ja/f4", 3, 0), 0);
			heard(test, t, k, (struct jrec[]){
				{ "f4", UN_EXT, 0x20, a, 3, a },
				{ "f4", UN_EXT | UN_CLOSE, 0x20, a, 3, a } }, 2);
			KUNIT_ASSERT_EQ(test, ws_commit(t), 0);
			si_says(test, t, a, "f4", k);
			st[0] = t->w.usn->first;
			st[1] = k->seen[1].usn + k->seen[1].len;
			st[2] = (y / JSIZE + 2) * JSIZE;
			st[3] = JSIZE;
			KUNIT_EXPECT_GT(test, st[0], st[1] - JSIZE);
			KUNIT_ASSERT_EQ(test, ws_finish(t), 0);
			look_at(test, t->ov, &after);
			KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
			KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
			free(after.text);
			jread(test, t->ov, st, k, from, &n);
			/* a record of 255 units takes 592 bytes, six to a page */
			KUNIT_EXPECT_GT(test, n, JSIZE / 4096 * 6 - 6 * 32);
			jrow(test, t->ov, &was[1]);
			KUNIT_EXPECT_TRUE(test, !memcmp(&was[0], &was[1],
							sizeof(was[0])));
			ws_free(t);
			free(t);
		}
		printf("        # %s: %u records after two wraps\n", v[i].name, n);
		free(before.text);
		ws_free(s);
		free(s);
	}
	KUNIT_EXPECT_GE(test, done, 2);
	free(l->seen);
	free(l);
	free(was);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * Below a folder with integrity: the records of EXP-912 and EXP-913 s1 and s4;
 * bytes below the end and another size, which no capture has there, as in any
 * file (F-V1X-063, F-WR-136)
 */
static void w1x_journal_sums(struct kunit *test)
{
	const u32 dir = 0x10 | ATTR_INTEG, at = 0x20 | ATTR_INTEG;
	struct vol v[MAX_VOLS];
	u32 nv, i, done = 0;

	refs_wver_test_old = true;
	nv = safe_vols(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		struct jlog *l = calloc(1, sizeof(*l));
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after;
		u64 from, y, st[4], safe, d;
		u32 n;

		KUNIT_ASSERT_TRUE(test, l && s);
		start(test, s, v[i].dev);
		if (!s->w.usn)
			goto next;
		done++;
		look_at(test, v[i].dev, &before);
		s->content = ws_lab_bytes;
		l->seen = calloc(JSEEN_MAX, sizeof(*l->seen));
		KUNIT_ASSERT_NOT_NULL(test, l->seen);
		l->commits = s->w.commits;
		from = s->w.usn->next;
		safe = dir_of(test, s, "/Safe");
		JOP(WS_MKDIR, "/Safe/sub", 0, 0);
		d = dir_of(test, s, "/Safe/sub");
		HEARD({ "sub", UN_NEW, dir, d, 0, safe },
		      { "sub", UN_NEW | UN_CLOSE, dir, d, 0, safe });
		JOP(WS_CREATE, "/Safe/sub/e", 0, 0);
		HEARD({ "e", UN_NEW, at, d, 1, d },
		      { "e", UN_NEW | UN_CLOSE, at, d, 1, d });
		JOP(WS_CREATE, "/Safe/sub/f", 70000, 0);
		HEARD({ "f", UN_NEW, at, d, 2, d },
		      { "f", UN_NEW | UN_EXT, at, d, 2, d },
		      { "f", UN_NEW | UN_EXT | UN_CLOSE, at, d, 2, d });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, d, "f", l);
		JOP(WS_APPEND, "/Safe/sub/f", 100, 0);
		HEARD({ "f", UN_EXT, at, d, 2, d },
		      { "f", UN_EXT | UN_CLOSE, at, d, 2, d });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, d, "f", l);
		JOP(WS_WRITE, "/Safe/sub/f", 5, 10);
		HEARD({ "f", UN_OVER, at, d, 2, d },
		      { "f", UN_OVER | UN_CLOSE, at, d, 2, d });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, d, "f", l);
		JOP(WS_WRITE, "/Safe/sub/f", 70099, 10);
		HEARD({ "f", UN_OVER | UN_EXT, at, d, 2, d },
		      { "f", UN_OVER | UN_EXT | UN_CLOSE, at, d, 2, d });
		JOP(WS_TRUNC, "/Safe/sub/f", 90000, 0);
		HEARD({ "f", UN_EXT, at, d, 2, d },
		      { "f", UN_EXT | UN_CLOSE, at, d, 2, d });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, d, "f", l);
		JOP(WS_TRUNC, "/Safe/sub/f", 1000, 0);
		HEARD({ "f", UN_TRUNC, at, d, 2, d },
		      { "f", UN_TRUNC | UN_CLOSE, at, d, 2, d });
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		si_says(test, s, d, "f", l);
		y = s->w.usn->next;
		JOP(WS_TRUNC, "/Safe/sub/f", 1000, 0);
		KUNIT_EXPECT_EQ(test, s->w.usn->next, y);
		KUNIT_ASSERT_EQ(test, core_move(test, s, "/Safe/sub/f", "/f out", NOW), 0);
		HEARD({ "f", UN_OLD, at, d, 2, d }, { "f out", UN_NAME, at, d, 2, 0x600 },
		      { "f out", UN_NAME | UN_CLOSE, at, d, 2, 0x600 });
		JOP(WS_DELETE, "/f out", 0, 0);
		HEARD({ "f out", UN_DEL | UN_CLOSE, at, d, 2, 0x600 });
		refs_wusn_payload(s->w.usn, st);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		st[1] = l->seen[l->n - 1].usn + l->seen[l->n - 1].len;
		look_at(test, s->ov, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		jread(test, s->ov, st, l, from, &n);
		free(before.text);
		free(after.text);
		free(l->seen);
next:
		ws_free(s);
		free(s);
		free(l);
	}
	KUNIT_EXPECT_EQ(test, done, 2);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A journal no fact describes: the mount is refused, nothing is written */
static void w1x_journal_refused(struct kunit *test)
{
	static const int how[] = { RB_V1X_MORE, RB_V1X_JOURNAL_VDL,
				   RB_V1X_JOURNAL_MAX };
	struct ws s;
	struct refs_dev *dev;
	char msg[128];
	u64 bytes;
	u8 minor, *img;
	u32 k;

	refs_wver_test_old = true;
	for (k = 0; k < 2 * ARRAY_SIZE(how); k++) {
		minor = 1 + k % 2;
		img = rb_v1x_volume(minor, how[k / 2], &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
		refs_free(img);
		memset(&s, 0, sizeof(s));
		KUNIT_EXPECT_EQ(test, ws_start(&s, dev, 0, msg, sizeof(msg)), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s.rec), 0);
		ws_free(&s);
		refs_dev_put(dev);
	}
	refs_wver_test_old = false;
}

static struct kunit_case refs_w1x_steps_test_cases[] = {
	KUNIT_CASE(w1x_rec_windows),
	KUNIT_CASE(w1x_rec_folders),
	KUNIT_CASE(w1x_sep_windows),
	KUNIT_CASE(w1x_sep_new),
	KUNIT_CASE(w1x_sd_windows),
	KUNIT_CASE(w1x_sd_pick),
	KUNIT_CASE(w1x_create),
	KUNIT_CASE(w1x_sd_add),
	KUNIT_CASE(w1x_sd_twin),
	KUNIT_CASE(w1x_create_refused),
	KUNIT_CASE(w1x_create_counter),
	KUNIT_CASE(w1x_create_many),
	KUNIT_CASE(w1x_names_pairs),
	KUNIT_CASE(w1x_create_cuts),
	KUNIT_CASE(w1x_own_cuts),
	KUNIT_CASE(w1x_data_model),
	KUNIT_CASE(w1x_extents),
	KUNIT_CASE(w1x_data_cuts),
	KUNIT_CASE(w1x_data_each),
	KUNIT_CASE(w1x_sparse),
	KUNIT_CASE(w1x_sparse_model),
	KUNIT_CASE(w1x_sparse_flag),
	KUNIT_CASE(w1x_sparse_limits),
	KUNIT_CASE(w1x_sparse_cuts),
	KUNIT_CASE(w1x_sparse_each),
	KUNIT_CASE(w1x_stream_windows),
	KUNIT_CASE(w1x_stream_model),
	KUNIT_CASE(w1x_stream_many),
	KUNIT_CASE(w1x_stream_refused),
	KUNIT_CASE(w1x_stream_cuts),
	KUNIT_CASE(w1x_sums_windows),
	KUNIT_CASE(w1x_sums_model),
	KUNIT_CASE(w1x_sums_steps),
	KUNIT_CASE(w1x_sums_rows),
	KUNIT_CASE(w1x_sums_long),
	KUNIT_CASE(w1x_sums_damage),
	KUNIT_CASE(w1x_sums_cuts),
	KUNIT_CASE(w1x_sums_folder),
	KUNIT_CASE(w1x_sums_folder_cuts),
	KUNIT_CASE(w1x_data_damage),
	KUNIT_CASE(w1x_data_full),
	KUNIT_CASE(w1x_ranges),
	KUNIT_CASE(w1x_large),
	KUNIT_CASE(w1x_space),
	KUNIT_CASE(w1x_ns_file),
	KUNIT_CASE(w1x_ns_leaves),
	KUNIT_CASE(w1x_ns_refused),
	KUNIT_CASE(w1x_names_lower),
	KUNIT_CASE(w1x_names_old),
	KUNIT_CASE(w1x_ns_cuts),
	KUNIT_CASE(w1x_ns_dir_cuts),
	KUNIT_CASE(w1x_ns_folder),
	KUNIT_CASE(w1x_ns_readonly),
	KUNIT_CASE(w1x_ns_reparse),
	KUNIT_CASE(w1x_setinfo_reparse),
	KUNIT_CASE(w1x_ns_mkdir),
	KUNIT_CASE(w1x_ns_names),
	KUNIT_CASE(w1x_ns_long),
	KUNIT_CASE(w1x_ns_move),
	KUNIT_CASE(w1x_ns_move_pages),
	KUNIT_CASE(w1x_ns_old_pages),
	KUNIT_CASE(w1x_ns_mixed_ids),
	KUNIT_CASE(w1x_low_counts),
	KUNIT_CASE(w1x_low_objects),
	KUNIT_CASE(w1x_ns_move_cuts),
	KUNIT_CASE(w1x_ns_kept),
	KUNIT_CASE(w1x_ns_kept_cuts),
	KUNIT_CASE(w1x_ns_over_dir),
	KUNIT_CASE(w1x_ns_over_dir_cuts),
	KUNIT_CASE(w1x_over),
	KUNIT_CASE(w1x_over_refused),
	KUNIT_CASE(w1x_others_refused),
	KUNIT_CASE(w1x_mixed),
	KUNIT_CASE(w1x_over_free),
	KUNIT_CASE(w1x_over_cuts),
	KUNIT_CASE(w1x_setinfo),
	KUNIT_CASE(w1x_readonly),
	KUNIT_CASE(w1x_journal),
	KUNIT_CASE(w1x_journal_sums),
	KUNIT_CASE(w1x_journal_refused),
	{}
};

static struct kunit_suite refs_w1x_steps_test_suite = {
	.name = "refs_w1x_steps",
	.test_cases = refs_w1x_steps_test_cases,
};

kunit_test_suite(refs_w1x_steps_test_suite);
