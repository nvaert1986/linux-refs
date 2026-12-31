// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_session_test.c - KUnit-style tests of the writer session on ReFS
 * 1.1 and 1.2 (spec 057 T038): a mount, the pages of folders copied to new
 * places without any other change, commits and the clean unmount; then a cut
 * at every write. Userspace only, everything in memory.
 *
 * Copying the root page of a folder is the smallest change there is: the
 * page, the object table and the checkpoint. Copying every page of a folder of
 * two levels needs new clusters too, so the three allocator tables change.
 * Neither changes what a reader sees, so the listing (names, sizes, times,
 * attributes, the hash of all data) must stay what it was in every state.
 *
 * The volumes: the builder's of 1.1 and 1.2 (invented content), and with
 * REFS_STRICT_V1X_IMAGES="FILE@OFFSET:..." in the environment (as in
 * refs_strict_v1x_test.c) Windows-made ones, read and never written.
 * REFS_W1X_SAVE=DIR writes each volume after the clean unmount to
 * DIR/NAME.raw, for the checks against the manifests.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_wdev.h"
#include "refs_wtx_int.h"
#include "refs_wver.h"
#include "tests/refs_build.h"
#include "tests/refs_wstep.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define FOLDER_SCHEMA	0x130
#define MAX_VOLS	8
#define MAX_KIDS	64
#define NCOMMITS	3
#define FIRST_USER_ID	0x600

struct vol {
	struct refs_dev *dev;
	bool built;
	char name[80];
};

static u32 vols(struct kunit *test, struct vol *v)
{
	const char *env = getenv("REFS_STRICT_V1X_IMAGES");
	char *list, *one, *save = NULL, *at;
	struct refs_dev *file;
	u32 n = 0;
	u64 bytes;
	u8 minor, *img;

	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_OK, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &v[n].dev), 0);
		refs_free(img);
		v[n].built = true;
		snprintf(v[n++].name, sizeof(v->name), "builder-1.%u", minor);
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

static void vols_put(struct vol *v, u32 n)
{
	while (n--)
		refs_dev_put(v[n].dev);
}

/* ---- what a reader and the strict checker say ---- */

struct look {
	struct ws_check c;
	char *text;	/* the listing, or NULL */
	u64 clock;
	bool unclean;
	u64 other;
};

static void look_free(struct look *l)
{
	free(l->text);
	memset(l, 0, sizeof(*l));
}

static void look_at(struct kunit *test, struct refs_dev *dev, bool list,
		    struct look *l)
{
	struct refs_volume *vol;
	struct refs_dev *view;
	size_t len = 0;
	FILE *f = NULL;

	memset(l, 0, sizeof(*l));
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	if (list)
		f = open_memstream(&l->text, &len);
	ws_check_dev(view, f, true, &l->c);
	if (f)
		fclose(f);
	if (!refs_volume_open(view, NULL, &vol)) {
		l->clock = vol->ck.clock;
		l->unclean = vol->ck.unclean;
		l->other = vol->ck.other_clock;
		refs_volume_close(vol);
	}
	refs_dev_put(view);
}

/* ---- the change ---- */

struct pick {
	/* a folder of one page, one of two levels, one whose clusters are
	 * named in pages of their own (F-V1X-051)
	 */
	u64 id[3];
	struct refs_volume *vol;
};

static int pick_obj(void *ctx, const struct refs_object *o)
{
	struct pick *p = ctx;
	struct refs_tree t = { .pc = &p->vol->pc, .root = &o->root,
			       .table_id = o->id };
	struct refs_page *pg;
	struct refs_wnode n;
	int ret, k;

	if (o->id < FIRST_USER_ID)
		return 0;
	ret = refs_tree_root(&t, &pg);
	if (ret)
		return ret;
	ret = pg->schema == FOLDER_SCHEMA ?
	      refs_wnode_load(&n, &p->vol->vbr, pg, pg->schema, NULL, NULL) : 1;
	refs_page_put(pg);
	if (ret)
		return ret < 0 ? ret : 0;
	k = n.own->raw ? 2 : n.level;
	if (n.level <= 1 && n.nrows <= MAX_KIDS && !p->id[k])
		p->id[k] = o->id;
	refs_wnode_release(&n);
	return 0;
}

/*
 * Fills the clusters folder @dir has with pages that go again before the
 * commit: the folder's own page then needs a new cluster, and the old one is
 * given back, so all of the allocator's tables have something to say
 */
static int crowd(struct ws *s, const struct refs_wtx_tbl *tbl,
		 const struct refs_pageref *root, struct refs_pageref *ref,
		 u32 max, u32 *n)
{
	struct refs_wtx *tx = s->w.tx;
	struct refs_wtx_own *own;
	struct refs_wnode page;
	u32 had;
	int ret;

	*n = 0;
	ret = refs_wtx_own_table(tx, tbl, root, &own);
	if (ret)
		return ret;
	had = own->rows.n;
	while (!ret && own->rows.n == had && *n < max) {
		ret = refs_wnode_init(&page, tx->pc->v, tbl->table_id, tbl->schema,
				      0, false, NULL, 0, NULL, NULL);
		if (!ret)
			ret = refs_wtx_put_own(tx, &page, NULL, own, &ref[*n]);
		if (!ret)
			(*n)++;
	}
	return ret;
}

enum how {
	PAGE,		/* the root page moves */
	CLUSTER,	/* and into another cluster */
	ALL,		/* the root page and every page below it move */
};

static int copy_folder(struct ws *s, u64 dir, enum how how)
{
	struct refs_wtx_tbl tbl = { .table_id = dir, .schema = FOLDER_SCHEMA };
	struct refs_wtx *tx = s->w.tx;
	struct refs_tree_step st[2] = {};
	struct refs_pageref kid[MAX_KIDS], extra[MAX_KIDS], nw;
	struct refs_wnode n;
	struct refs_object o;
	u32 i, kids = 0, more = 0;
	int ret;

	ret = refs_obj_lookup(s->w.vol, dir, &o);
	if (!ret)
		ret = refs_wtx_load(tx, &tbl, &o.root, true, &n);
	if (ret)
		return ret;
	for (i = 0; how == ALL && n.level == 1 && i < n.nrows && i < MAX_KIDS && !ret; i++)
		ret = refs_wtx_ref_get(tx, n.rows[i].val, &kid[kids++]);
	if (!ret && how == CLUSTER)
		ret = crowd(s, &tbl, &o.root, extra, MAX_KIDS, &more);
	if (!ret && !kids)
		ret = refs_wtx_put(tx, &n, &o.root, &nw);
	refs_wnode_release(&n);
	for (i = 0; i < more && !ret; i++)
		ret = refs_wtx_drop(tx, dir, &extra[i]);
	/* the folder's clusters have to be open before a page of it moves */
	if (!ret && kids) {
		struct refs_wtx_own *own;

		ret = refs_wtx_own_table(tx, &tbl, &o.root, &own);
	}
	for (i = 0; i < kids && !ret; i++) {
		st[0] = (struct refs_tree_step){ o.root, i, kids, 1 };
		st[1] = (struct refs_tree_step){ kid[i], 0, 1, 0 };
		ret = refs_wtx_load(tx, &tbl, &kid[i], false, &n);
		if (!ret)
			ret = refs_wtx_cow(tx, &tbl, st, 2, &n, &nw);
	}
	if (!ret)
		ret = refs_wtx_obj_root(tx, dir, &nw);
	return refs_wsess_done(&s->w, ret, 0);
}

/*
 * The folder's page goes into a 64 MiB range that has no row in table 0x0D
 * yet: every clear cluster of the other ranges is taken for the time being
 */
static int copy_new_range(struct ws *s, u64 dir)
{
	struct refs_w1x_alloc *al = s->w.al1;
	const struct refs_w1x_atab *d = &al->tab[REFS_W1X_0D];
	struct { u64 c; u32 n; } *got;
	u32 n = 0, len, had = d->n, mark;
	int ret = 0;

	got = calloc(1 << 16, sizeof(*got));
	if (!got)
		return -ENOMEM;
	while (!ret && n < 1 << 16) {
		mark = refs_w1x_alloc_mark(al);
		ret = refs_w1x_data_take(al, 1, 1024, &got[n].c, &len);
		got[n].n = len;
		if (!ret && d->n != had) {
			/* the first one of a new range: not yet */
			refs_w1x_alloc_undo(al, mark);
			break;
		}
		n += !ret;
	}
	if (!ret)
		ret = copy_folder(s, dir, CLUSTER);
	if (!ret && d->n != had + 1)
		ret = -ENOENT;
	while (n-- && !ret)
		ret = refs_w1x_data_free(al, got[n].c, got[n].n);
	free(got);
	return ret;
}

/* Has the volume a range without a row? */
static bool range_free(struct kunit *test, struct refs_dev *base)
{
	struct refs_w1x_alloc al;
	struct refs_volume *vol;
	bool ret;

	KUNIT_ASSERT_EQ(test, refs_volume_open(base, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&al, vol), 0);
	ret = al.tab[REFS_W1X_0D].n < al.nblocks / 0x1000;
	refs_w1x_alloc_release(&al);
	refs_volume_close(vol);
	return ret;
}

/* ---- a session ---- */

static void page_owned(struct kunit *test, struct refs_dev *dev, u64 dir)
{
	struct refs_wtx_tbl tbl = { .table_id = dir, .schema = FOLDER_SCHEMA };
	struct refs_volume *vol;
	struct refs_object o;
	struct refs_page *pg;
	struct refs_tree t;
	struct refs_wnode n;
	bool found = false;
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	t = (struct refs_tree){ .pc = &vol->pc, .root = &o.root,
				.table_id = tbl.table_id };
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_load(&n, &vol->vbr, pg, tbl.schema, NULL,
					      NULL), 0);
	refs_page_put(pg);
	for (i = 0; i < n.own->n; i++)
		found |= n.own->rows[i].start == (o.root.lcn[0] & ~3ULL) &&
			 (n.own->rows[i].set >> (o.root.lcn[0] & 3) & 1);
	KUNIT_EXPECT_TRUE(test, found);
	refs_wnode_release(&n);
	refs_volume_close(vol);
}

/* The mount writes and flushes nothing; an unmount without a change neither */
static void start(struct kunit *test, struct ws *s, struct refs_dev *base)
{
	char msg[128] = "";
	int ret;

	memset(s, 0, sizeof(*s));
	ret = ws_start(s, base, 0, msg, sizeof(msg));
	KUNIT_EXPECT_STREQ(test, msg, "");
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, refs_wdev_nevents(s->rec), 0);
}

/*
 * One session: commit 1 copies a folder's page beside the old one, commit 2
 * into a new cluster, commit 3 beside it again; commits 2 and 3 also copy
 * every page of a folder of two levels and of one whose clusters are named in
 * pages of their own, where the volume has one. With @range
 * the new cluster of commit 2 is the first one of a 64 MiB range. @cuts gets
 * the number of events after each commit.
 */
static void session(struct kunit *test, struct ws *s, struct refs_dev *base,
		    const u64 *id, bool range, u32 *cuts)
{
	u32 i;

	start(test, s, base);
	for (i = 0; i < NCOMMITS; i++) {
		if (i == 1 && range)
			KUNIT_ASSERT_EQ(test, copy_new_range(s, id[0]), 0);
		else
			KUNIT_ASSERT_EQ(test, copy_folder(s, id[0], i == 1 ?
							  CLUSTER : PAGE), 0);
		if (i && id[1])
			KUNIT_ASSERT_EQ(test, copy_folder(s, id[1], ALL), 0);
		if (i && id[2])
			KUNIT_ASSERT_EQ(test, copy_folder(s, id[2], ALL), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		cuts[i] = refs_wdev_nevents(s->rec);
	}
	KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
}

static void find(struct kunit *test, struct refs_dev *base, u64 *id)
{
	struct refs_dev *view;
	struct pick p = {};

	KUNIT_ASSERT_EQ(test, ws_view_create(base, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &p.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_iter(p.vol, pick_obj, &p), 0);
	refs_volume_close(p.vol);
	refs_dev_put(view);
	memcpy(id, p.id, sizeof(p.id));
	KUNIT_ASSERT_NE(test, id[0], 0);
}

static void save(struct refs_dev *dev, const char *name)
{
	const char *dir = getenv("REFS_W1X_SAVE");
	static const u8 zero[1 << 16];
	static u8 buf[1 << 16];
	char path[512];
	u64 off;
	FILE *f;

	if (!dir)
		return;
	snprintf(path, sizeof(path), "%s/%s.raw", dir, name);
	f = fopen(path, "wb");
	for (off = 0; f && off < dev->size; off += sizeof(buf)) {
		size_t n = dev->size - off < sizeof(buf) ? dev->size - off :
							   sizeof(buf);

		if (refs_dev_read(dev, off, buf, n) || !memcmp(buf, zero, n))
			continue;
		fseeko(f, (off_t)off, SEEK_SET);
		fwrite(buf, 1, n, f);
	}
	if (f) {
		fflush(f);
		if (ftruncate(fileno(f), (off_t)dev->size))
			fprintf(stderr, "# cannot size %s\n", path);
		fclose(f);
	}
}

/* Each write is one block that a commit may write, and nothing else */
static void writes_allowed(struct kunit *test, const struct ws *s,
			   const struct refs_dev *base, const u64 *id,
			   const struct refs_volume *vol, bool range,
			   const char *name)
{
	u64 fixed[] = { 0, REFS_V1X_SUPB_BLOCK, vol->vbr.v1x_blocks - 1,
			vol->vbr.v1x_blocks - 2, vol->vbr.v1x_blocks - 3 };
	u32 i, k, n[6] = {};

	for (i = 0; i < refs_wdev_nevents(s->rec); i++) {
		const struct refs_wev *ev = refs_wdev_event(s->rec, i);
		const u8 *b;
		u64 block, tid;

		if (ev->kind == REFS_WEV_FLUSH)
			continue;
		b = refs_wdev_data(s->rec, ev);
		block = ev->off / BS;
		KUNIT_ASSERT_EQ(test, ev->off % BS, 0);
		KUNIT_ASSERT_EQ(test, ev->len, BS);
		for (k = 0; k < ARRAY_SIZE(fixed); k++)
			KUNIT_ASSERT_NE(test, block, fixed[k]);
		KUNIT_ASSERT_EQ(test, refs_le64(b), block);
		if (block == vol->sb.ckpt_lcn[0] || block == vol->sb.ckpt_lcn[1]) {
			n[0]++;
			continue;
		}
		tid = refs_le64(b + 0x18);
		KUNIT_ASSERT_TRUE(test, tid == id[0] || tid == id[1] ||
				  tid == id[2] || tid == 2 || tid == 0x0C ||
				  tid == 0x0D || tid == 0x0E);
		n[1] += tid == id[0] || tid == id[1] || tid == id[2];
		n[2] += tid == 2;
		n[3] += tid == 0x0C;
		n[4] += tid == 0x0D;
		n[5] += tid == 0x0E;
	}
	printf("        # %s: %u checkpoints, pages: %u of folders, %u of table 0x2,",
	       name, n[0], n[1], n[2]);
	printf(" %u of 0xc, %u of 0xd, %u of 0xe\n", n[3], n[4], n[5]);
	KUNIT_EXPECT_EQ(test, n[0], NCOMMITS + 2);
	KUNIT_EXPECT_EQ(test, n[5], range);
	KUNIT_EXPECT_EQ(test, !n[3], !n[4]);
}

static void sessions(struct kunit *test, bool range)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct look before, after, mid;
		struct refs_volume *vol;
		struct refs_dev *view;
		u32 cuts[NCOMMITS];
		u64 id[3];

		KUNIT_ASSERT_NOT_NULL(test, s);
		if (range && !range_free(test, v[i].dev)) {
			free(s);
			continue;
		}
		find(test, v[i].dev, id);
		look_at(test, v[i].dev, true, &before);
		KUNIT_ASSERT_TRUE(test, before.c.listed && before.c.strict_run);
		/* an old checker finding on a volume of Windows is not ours */
		if (v[i].built)
			KUNIT_EXPECT_EQ(test, before.c.errors, 0);

		/* nothing changed: nothing is written (FR-006) */
		start(test, s, v[i].dev);
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s->rec), 0);
		ws_free(s);

		session(test, s, v[i].dev, id, range, cuts);
		/* what Windows holds back is not free (F-V1X-058); the counts hold */
		{
			const struct refs_w1x_alloc *al = s->w.al1;
			u64 want = al->free > al->keep ? al->free - al->keep : 0;

			KUNIT_EXPECT_GE(test, al->keep, REFS_W1X_KEEP);
			KUNIT_EXPECT_EQ(test, refs_wsess_free_clusters(&s->w), want);
			KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), -EROFS);
		}
		look_at(test, s->ov, true, &after);
		KUNIT_EXPECT_STREQ(test, after.c.first, before.c.first);
		KUNIT_EXPECT_EQ(test, after.c.errors, before.c.errors);
		KUNIT_EXPECT_EQ(test, after.c.warnings, before.c.warnings);
		KUNIT_EXPECT_EQ(test, after.c.read_errors, 0);
		KUNIT_EXPECT_TRUE(test, after.c.clean);
		KUNIT_EXPECT_TRUE(test, !strcmp(before.text, after.text));
		KUNIT_EXPECT_EQ(test, after.clock, before.clock + NCOMMITS + 2);
		KUNIT_EXPECT_EQ(test, after.other, after.clock - 1);

		KUNIT_ASSERT_EQ(test, ws_view_create(v[i].dev, &view), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
		writes_allowed(test, s, v[i].dev, id, vol, range, v[i].name);
		for (k = 0; k < 2; k++) {
			u8 b[BS];

			KUNIT_ASSERT_EQ(test, refs_dev_read(s->ov,
							    vol->sb.ckpt_lcn[k] * BS,
							    b, BS), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(b + REFS_V1X_CKPT_PAYLOAD_OFF),
					0x128);
			KUNIT_EXPECT_EQ(test, refs_le32(b + REFS_V1X_CKPT_PAYLOAD_LEN),
					0x20);
		}
		refs_volume_close(vol);
		refs_dev_put(view);
		page_owned(test, s->ov, id[0]);
		if (id[1])
			page_owned(test, s->ov, id[1]);
		save(s->ov, v[i].name);

		/* and mounted again, from what is there now */
		{
			struct ws *t = calloc(1, sizeof(*t));
			struct refs_dev *over;

			KUNIT_ASSERT_NOT_NULL(test, t);
			KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &over), 0);
			start(test, t, over);
			KUNIT_ASSERT_EQ(test, copy_folder(t, id[0], PAGE), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(t), 0);
			look_at(test, t->ov, true, &mid);
			KUNIT_EXPECT_TRUE(test, mid.unclean);
			KUNIT_EXPECT_EQ(test, mid.c.errors, before.c.errors);
			KUNIT_EXPECT_TRUE(test, !strcmp(before.text, mid.text));
			KUNIT_EXPECT_EQ(test, ws_finish(t), 0);
			ws_free(t);
			free(t);
			refs_dev_put(over);
			look_free(&mid);
		}
		look_free(&before);
		look_free(&after);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- a cut at every write ---- */

static void w1x_session(struct kunit *test)
{
	sessions(test, false);
}

/* The builder's volumes have one range: this one needs images */
static void w1x_range(struct kunit *test)
{
	sessions(test, true);
}

/* The first @n events on @base; of the last write only @torn bytes, 0: all;
 * event @skip is lost
 */
static void state(struct kunit *test, const struct refs_wdev *rec,
		  struct refs_dev *base, u32 n, u32 torn, u32 skip,
		  struct refs_dev **out)
{
	u32 i;

	KUNIT_ASSERT_EQ(test, ws_ov_create(base, out), 0);
	for (i = 0; i < n; i++) {
		const struct refs_wev *ev = refs_wdev_event(rec, i);

		if (ev->kind == REFS_WEV_FLUSH || i == skip)
			continue;
		KUNIT_ASSERT_EQ(test,
				refs_dev_write(*out, ev->off,
					       refs_wdev_data(rec, ev),
					       torn && i == n - 1 ? torn : ev->len),
				0);
	}
}

struct cutrun {
	struct kunit *test;
	const char *name;
	struct look before;
	struct look one;	/* the volume before, its newer slot damaged */
	u64 slot[2];
	u32 states;
	u32 older;
};

static void damage(struct kunit *test, struct refs_dev *dev, u64 block)
{
	u8 b;

	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, block * BS + 0x100, &b, 1), 0);
	b ^= 0x5A;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, block * BS + 0x100, &b, 1), 0);
}

/*
 * Half a checkpoint beside a good one is an unclean volume (FR-007), never a
 * damaged one, and the good one is whole: it is written (FR-009)
 */
static void check_torn(struct kunit *test, struct refs_dev *dev)
{
	struct refs_volume *vol;
	char msg[REFS_WGATE_MSG_LEN] = "";

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_EXPECT_EQ(test, refs_wgate_mount(vol, REFS_WGATE_RW, msg,
					       sizeof(msg)), 0);
	KUNIT_EXPECT_STREQ(test, msg, "");
	refs_volume_close(vol);
}

/* The state a cut leaves is a whole one, with clock @lo to @hi */
static void check_state(struct cutrun *r, struct refs_dev *dev, u64 lo, u64 hi,
			bool list, bool older, u32 n, u32 torn)
{
	struct kunit *test = r->test;
	struct refs_volume *vol;
	struct look l;
	bool ok;

	look_at(test, dev, list, &l);
	ok = l.c.opened && l.c.errors == r->before.c.errors &&
	     !l.c.read_errors && l.clock >= lo &&
	     l.clock <= hi && (!list || !strcmp(l.text, r->before.text));
	if (!ok) {
		printf("        # %s: %u events, torn %u: opened %d errors %u",
		       r->name, n, torn, l.c.opened, l.c.errors);
		printf(" read errors %u clock %llu (%llu to %llu) %s\n",
		       l.c.read_errors, (unsigned long long)l.clock,
		       (unsigned long long)lo, (unsigned long long)hi,
		       l.c.first);
	}
	KUNIT_EXPECT_TRUE(test, ok);
	r->states++;
	look_free(&l);
	if (!older)
		return;
	/* the slot written last is lost after all: the one before is whole */
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	n = vol->ck.copy;
	refs_volume_close(vol);
	damage(test, dev, r->slot[n]);
	look_at(test, dev, list, &l);
	/* a clean volume has two good slots: that error is the damage's own */
	ok = l.c.opened && l.c.errors == (l.c.clean ? r->one.c.errors :
							   r->before.c.errors) &&
	     !l.c.read_errors &&
	     l.clock == hi - 1 && (!list || !strcmp(l.text, r->before.text));
	if (!ok) {
		printf("        # %s: the older checkpoint: opened %d errors %u (%u)",
		       r->name, l.c.opened, l.c.errors, r->one.c.errors);
		printf(" read errors %u clock %llu, %llu wanted: %s\n",
		       l.c.read_errors, (unsigned long long)l.clock,
		       (unsigned long long)(hi - 1), l.c.first);
	}
	KUNIT_EXPECT_TRUE(test, ok);
	r->older++;
	look_free(&l);
}

static void cut_sessions(struct kunit *test, bool range)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, n, k;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct cutrun r = { .test = test, .name = v[i].name };
		struct refs_volume *vol;
		struct refs_dev *view, *d;
		u32 cuts[NCOMMITS], fl = 0;
		u64 id[3], clock;

		KUNIT_ASSERT_NOT_NULL(test, s);
		if (range && !range_free(test, v[i].dev)) {
			free(s);
			continue;
		}
		find(test, v[i].dev, id);
		look_at(test, v[i].dev, true, &r.before);
		clock = r.before.clock;
		KUNIT_ASSERT_EQ(test, ws_view_create(v[i].dev, &view), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
		r.slot[0] = vol->sb.ckpt_lcn[0];
		r.slot[1] = vol->sb.ckpt_lcn[1];
		KUNIT_ASSERT_EQ(test, ws_ov_create(v[i].dev, &d), 0);
		damage(test, d, vol->ck.lcn);
		look_at(test, d, false, &r.one);
		check_torn(test, d);
		refs_dev_put(d);
		refs_volume_close(vol);
		refs_dev_put(view);

		session(test, s, v[i].dev, id, range, cuts);
		for (n = 0; n <= refs_wdev_nevents(s->rec); n++) {
			const struct refs_wev *ev =
				n ? refs_wdev_event(s->rec, n - 1) : NULL;
			bool wr = ev && ev->kind == REFS_WEV_WRITE;
			bool ck = wr && (ev->off / BS == r.slot[0] ||
					 ev->off / BS == r.slot[1]);
			u64 was = clock;

			clock += ck;
			state(test, s->rec, v[i].dev, n, 0, REFS_WDEV_NEVER, &d);
			check_state(&r, d, clock, clock, true, ck, n, 0);
			refs_dev_put(d);
			if (ev && !wr)
				fl = n;
			if (!wr)
				continue;
			/* a write that is not flushed may be lost alone */
			for (k = fl; k + 1 < n; k++) {
				state(test, s->rec, v[i].dev, n, 0, k, &d);
				check_state(&r, d, clock, clock, false, false, n, 0);
				refs_dev_put(d);
			}
			/* torn: half a checkpoint is none, half a page unused */
			for (k = 512; k < BS; k += v[i].built || k < 4096 || ck ?
						    512 : 4096) {
				state(test, s->rec, v[i].dev, n, k,
				      REFS_WDEV_NEVER, &d);
				check_state(&r, d, was, clock, false, false, n, k);
				if (ck)
					check_torn(test, d);
				refs_dev_put(d);
			}
		}
		printf("        # %s: %u events, %u states, %u times the older checkpoint\n",
		       v[i].name, refs_wdev_nevents(s->rec), r.states, r.older);
		look_free(&r.before);
		look_free(&r.one);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static void w1x_cuts(struct kunit *test)
{
	cut_sessions(test, false);
}

/* With the row of a new range and its bit in one commit (FR-022) */
static void w1x_range_cuts(struct kunit *test)
{
	cut_sessions(test, true);
}

/* An event that fails: poisoned, and the volume is as before or after */
static void w1x_fail(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, k, all;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < 2; i++) {
		struct look before;
		u64 id[3];

		find(test, v[i].dev, id);
		look_at(test, v[i].dev, true, &before);
		for (k = 0, all = 1; k < all; k++) {
			struct ws *s = calloc(1, sizeof(*s));
			struct look l;

			KUNIT_ASSERT_NOT_NULL(test, s);
			start(test, s, v[i].dev);
			if (k)
				refs_wdev_fail_at(s->rec, k - 1);
			/* event 0 is the flush before the first place is taken */
			KUNIT_ASSERT_EQ(test, copy_folder(s, id[0], CLUSTER),
					k == 1 ? -EIO : 0);
			if (!k) {
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
				all = refs_wdev_nevents(s->rec) + 1;
			} else {
				KUNIT_EXPECT_EQ(test, ws_commit(s), -EIO);
				KUNIT_EXPECT_TRUE(test, s->w.poisoned);
				KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w),
						-EROFS);
				KUNIT_EXPECT_EQ(test, refs_wsess_free_clusters(&s->w),
						0);
				KUNIT_EXPECT_EQ(test, refs_wsess_close(&s->w), -EIO);
			}
			look_at(test, s->ov, true, &l);
			KUNIT_EXPECT_TRUE(test, l.c.opened && !l.c.errors &&
					  !l.c.read_errors);
			KUNIT_EXPECT_TRUE(test, !strcmp(l.text, before.text));
			look_free(&l);
			ws_free(s);
			free(s);
		}
		KUNIT_EXPECT_GT(test, all, 8);
		look_free(&before);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * No room for the allocator's own pages: refused before a change begins. A
 * used cluster marked free: the change is refused, the mount takes no other
 * one, and what was changed before is committed (FR-021, FR-051)
 */
static void w1x_refused(struct kunit *test)
{
	struct vol v[MAX_VOLS];
	u32 nv, i, mark;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < 2; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_w1x_alloc *al;
		struct refs_object o;
		struct look before, l;
		u64 id[3], b;
		u8 *bm;

		KUNIT_ASSERT_NOT_NULL(test, s);
		find(test, v[i].dev, id);
		look_at(test, v[i].dev, true, &before);
		start(test, s, v[i].dev);
		al = s->w.al1;
		mark = refs_w1x_alloc_mark(al);
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), 0);
		while (!refs_w1x_commit_room(al))
			KUNIT_ASSERT_EQ(test, refs_w1x_run_take(al, &b), 0);
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), -ENOSPC);
		refs_w1x_alloc_undo(al, mark);
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), 0);

		KUNIT_ASSERT_EQ(test, copy_folder(s, id[0], PAGE), 0);
		KUNIT_ASSERT_NE(test, id[2], 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(s->w.vol, 0x701, &o), 0);
		KUNIT_ASSERT_NE(test, id[0], 0x701);
		bm = &al->tab[REFS_W1X_0D].rows[0].bm[o.root.lcn[0] / 32];
		*bm ^= (u8)(1U << (o.root.lcn[0] / 4 % 8));
		KUNIT_EXPECT_EQ(test, copy_folder(s, 0x701, PAGE), -EROFS);
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), -EROFS);
		*bm ^= (u8)(1U << (o.root.lcn[0] / 4 % 8));
		KUNIT_EXPECT_EQ(test, refs_wsess_check(&s->w), -EROFS);
		KUNIT_EXPECT_FALSE(test, s->w.poisoned);
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		look_at(test, s->ov, true, &l);
		KUNIT_EXPECT_EQ(test, l.c.errors, 0);
		KUNIT_EXPECT_EQ(test, l.clock, before.clock + 3);
		KUNIT_EXPECT_TRUE(test, !strcmp(l.text, before.text));
		look_free(&l);
		look_free(&before);
		ws_free(s);
		free(s);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A device that notes which blocks are read */
struct seen {
	struct refs_dev dev;
	struct refs_dev *below;
	u8 *map;
};

static int seen_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct seen *s = dev->priv;
	u64 b;

	for (b = off / REFS_V1X_BLOCK_SIZE; b <= (off + len - 1) / REFS_V1X_BLOCK_SIZE; b++)
		s->map[b] = 1;
	return refs_dev_read(s->below, off, buf, len);
}

static const struct refs_dev_ops seen_ops = { .read = seen_read };

/* Take the pages of a tree out of the map; returns how many there are */
static u32 seen_tree(struct kunit *test, struct seen *s, struct refs_volume *vol,
		     const struct refs_pageref *ref, u64 id, bool root,
		     bool below)
{
	struct refs_page *pg = NULL;
	u32 i, n = 1;

	s->map[ref->lcn[0]] = 0;
	KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc, NULL, ref, id,
					     root ? REFS_PAGE_ROOT : 0, &pg), 0);
	for (i = 0; below && pg->level && i < pg->nrows; i++) {
		struct refs_pageref child;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(row.val, row.val_len,
							 REFS_V1X_REF_SIZE, 0,
							 &child), 0);
		n += seen_tree(test, s, vol, &child, id, false, true);
	}
	refs_page_put(pg);
	return n;
}

/*
 * The start of a session reads the superblocks, the checkpoints, the six roots
 * and the three allocator tables, and walks nothing (FR-006); the one page more
 * is the root of folder 0x520, where a change journal would be. What the reader
 * and the gate read before it, a root page per object, is not counted (FR-008)
 */
static void w1x_start_reads(struct kunit *test)
{
	static const u64 ids[6] = { 2, 0x0E, 0x0D, 0x0C, 1, 3 };
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct seen d = { .below = v[i].dev };
		u64 nb = v[i].dev->size / REFS_V1X_BLOCK_SIZE, b, vb;
		struct refs_open_opts opts = {};
		struct refs_volume *vol;
		struct refs_object o;
		struct refs_ns *ns;
		char msg[128] = "";
		u32 pages = 0, extra = 0;

		KUNIT_ASSERT_NOT_NULL(test, s);
		d.dev = *v[i].dev;
		d.dev.ops = &seen_ops;
		d.dev.priv = &d;
		d.map = calloc(1, nb + 1);
		KUNIT_ASSERT_NOT_NULL(test, d.map);
		d.dev.writable = true;
		KUNIT_ASSERT_EQ(test, refs_volume_open(&d.dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		KUNIT_ASSERT_EQ(test, refs_wgate_mount(vol, REFS_WGATE_RW, msg,
						       sizeof(msg)), 0);
		memset(d.map, 0, nb);
		KUNIT_ASSERT_EQ(test, refs_wsess_start(&s->w, &d.dev, &opts, vol, ns,
						       REFS_WSESS_COMMIT_DEFAULT), 0);
		s->started = true;
		KUNIT_ASSERT_EQ(test, refs_volume_open(v[i].dev, &opts, &vol), 0);
		vb = vol->vbr.v1x_blocks;
		for (k = 0; k < 6; k++)
			pages += seen_tree(test, &d, vol, &vol->ck.roots[k], ids[k], true,
					   k >= 1 && k <= 3);
		d.map[0] = 0;
		d.map[REFS_V1X_SUPB_BLOCK] = 0;
		d.map[vb - 2] = 0;
		d.map[vb - 3] = 0;
		d.map[vol->sb.ckpt_lcn[0]] = 0;
		d.map[vol->sb.ckpt_lcn[1]] = 0;
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x520, &o), 0);
		KUNIT_EXPECT_EQ(test, d.map[o.root.lcn[0]], 1);
		d.map[o.root.lcn[0]] = 0;
		for (b = 0; b < nb; b++)
			if (d.map[b]) {
				printf("        # %s: block 0x%llx read\n", v[i].name,
				       (unsigned long long)b);
				extra++;
			}
		printf("        # %s: %u pages of the roots and the allocator, %u others\n",
		       v[i].name, pages, extra);
		KUNIT_EXPECT_EQ(test, extra, 0);
		refs_volume_close(vol);
		ws_free(s);
		free(s);
		free(d.map);
	}
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* A volume with a change journal is not written yet (slice 8) */
static void w1x_journal(struct kunit *test)
{
	u8 minor;

	refs_wver_test_old = true;
	for (minor = 1; minor <= 2; minor++) {
		struct ws *s = calloc(1, sizeof(*s));
		struct refs_dev *dev;
		char msg[128] = "";
		u64 bytes;
		u8 *img;

		KUNIT_ASSERT_NOT_NULL(test, s);
		img = rb_v1x_volume(minor, RB_V1X_MORE, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
		refs_free(img);
		KUNIT_EXPECT_EQ(test, ws_start(s, dev, 0, msg, sizeof(msg)),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s->rec), 0);
		ws_free(s);
		free(s);
		refs_dev_put(dev);
	}
	refs_wver_test_old = false;
}

static struct kunit_case refs_w1x_session_test_cases[] = {
	KUNIT_CASE(w1x_session),
	KUNIT_CASE(w1x_cuts),
	KUNIT_CASE(w1x_range),
	KUNIT_CASE(w1x_range_cuts),
	KUNIT_CASE(w1x_fail),
	KUNIT_CASE(w1x_refused),
	KUNIT_CASE(w1x_start_reads),
	KUNIT_CASE(w1x_journal),
	{}
};

static struct kunit_suite refs_w1x_session_test_suite = {
	.name = "refs_w1x_session",
	.test_cases = refs_w1x_session_test_cases,
};

kunit_test_suite(refs_w1x_session_test_suite);
