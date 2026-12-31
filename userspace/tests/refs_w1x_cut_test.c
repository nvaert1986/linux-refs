// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_cut_test.c - KUnit-style crash tests of whole sequences on ReFS 1.1
 * and 1.2 (spec 057 T086, SC-001, CR-1, CR-2, CR-5): every kind of operation
 * one after the other in one mount, a commit after each group, then a cut at
 * every write. Userspace only, everything in memory; both drivers use this
 * writer, and their own part of T086 is in tests/lab/w21.
 *
 * A cut is every prefix of the write log, with what was not flushed kept,
 * lost at random, torn, or lost one write at a time. Every such volume must
 * have no error for the strict checker, read back whole, and be the state of
 * the newest checkpoint that got there; bytes that are written in place are the
 * old or the new ones. A block that the newest flushed checkpoint needs is
 * written by nobody, and blocks that no checkpoint needs any more do come back
 * into use, as whole clusters and in clusters a folder keeps.
 *
 * And what stops in the middle: a volume with next to no room, no memory, a
 * write that fails. And what comes after a cut (T097, CR-6): such a volume
 * mounted again and written, with the same cuts.
 *
 * The volumes: the builder's of 1.1 and 1.2 (invented content), and with
 * REFS_STRICT_V1X_IMAGES="FILE@OFFSET:..." in the environment (as in
 * refs_strict_v1x_test.c) Windows-made ones, read and never written.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_le.h"
#include "refs_name.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_w1x_walk.h"
#include "refs_wgate.h"
#include "refs_wdev.h"
#include "refs_wver.h"
#include "tests/refs_build.h"
#include "tests/refs_wstep.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define PER_CLUSTER	4
#define MAX_VOLS	8
#define MAX_STATES	256
#define WIDE		3	/* ranges of 64 MiB of a built volume */
#define MANY		45	/* files, enough to split a leaf */
#define MAX_ENTRIES	60	/* of a volume whose states are all listed */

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
		img = rb_v1x_volume_of(minor, RB_V1X_OK, WIDE, &bytes);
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

/* ---- a device that notes which blocks are read ---- */

struct seen {
	struct refs_dev dev;
	struct refs_dev *below;
	u8 *map;
	u8 bit;
};

static int seen_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct seen *s = dev->priv;
	u64 b;

	for (b = off / BS; b <= (off + len - 1) / BS; b++)
		s->map[b] |= s->bit;
	return refs_dev_read(s->below, off, buf, len);
}

static const struct refs_dev_ops seen_ops = { .read = seen_read };

/* ---- the states ---- */

#define NEED_META	1	/* the checker reads it */
#define NEED_DATA	2	/* the reader reads it */

struct state {
	char *text;		/* the listing */
	u64 clock;
	u32 ev;			/* events when its commit was done */
	u8 *need;		/* NEED_* of each block */
	const char *inplace;	/* the file its operations write in place */
	u8 *was;		/* and what that one held before and after */
	u8 *is;
	u64 len;
};

struct hist {
	struct kunit *test;
	struct state st[MAX_STATES];
	u32 n;
	u64 blocks;
	u64 slot[2];
	const char *inplace;
	bool first_unclean;
	bool dirty;		/* the volume was not shut down cleanly */
	u32 again;		/* each such cut is mounted and written again */
	u32 agains;
};

/* The whole content of file @path */
static u8 *content(struct kunit *test, struct refs_dev *dev, const char *path,
		   u64 *len)
{
	u8 n16[512], stored[2 * REFS_NS_NAME_MAX], *buf;
	struct refs_stream_info info;
	struct refs_volume *vol;
	struct refs_stream *s;
	struct refs_dev *view;
	struct refs_entry e;
	struct refs_ns *ns;
	u32 done = 0;
	size_t units;

	KUNIT_ASSERT_EQ(test, refs_utf8_to_utf16(path, strlen(path), n16,
						 sizeof(n16) / 2, &units), 0);
	KUNIT_ASSERT_EQ(test, ws_view_create(dev, &view), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_resolve(ns, n16, (u16)units, &e, stored), 0);
	KUNIT_ASSERT_EQ(test, refs_stream_open(ns, &e, REFS_S_DATA, NULL, 0, &s), 0);
	refs_stream_stat(s, &info);
	buf = calloc(1, info.size + 1);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, buf, (u32)info.size, &done), 0);
	KUNIT_ASSERT_EQ(test, done, (u32)info.size);
	*len = info.size;
	refs_stream_close(s);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(view);
	return buf;
}

/* What the volume is now, a new state */
static void state_add(struct hist *h, struct refs_dev *dev, u32 ev)
{
	struct kunit *test = h->test;
	struct seen d = { .below = dev };
	struct refs_strict_report r = {};
	struct refs_volume *vol;
	struct refs_dev *view;
	struct ws_check c;
	struct state *s;
	size_t len = 0;
	FILE *f;

	KUNIT_ASSERT_TRUE(test, h->n < MAX_STATES);
	s = &h->st[h->n];
	h->blocks = dev->size / BS;
	s->need = calloc(1, h->blocks + 1);
	KUNIT_ASSERT_NOT_NULL(test, s->need);
	d.dev = *dev;
	d.dev.ops = &seen_ops;
	d.dev.priv = &d;
	d.map = s->need;
	d.bit = NEED_META;
	KUNIT_ASSERT_EQ(test, refs_volume_open(&d.dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	KUNIT_EXPECT_EQ(test, r.errors, 0);
	refs_strict_free(&r);
	s->clock = vol->ck.clock;
	if (!h->n) {
		h->first_unclean = vol->ck.unclean;
		h->dirty = refs_w1x_dirty(vol);
	} else {
		KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
	}
	h->slot[0] = vol->sb.ckpt_lcn[0];
	h->slot[1] = vol->sb.ckpt_lcn[1];
	refs_volume_close(vol);
	d.bit = NEED_DATA;
	KUNIT_ASSERT_EQ(test, ws_view_create(&d.dev, &view), 0);
	f = open_memstream(&s->text, &len);
	KUNIT_ASSERT_EQ(test, ws_check_dev(view, f, false, &c), 0);
	fclose(f);
	refs_dev_put(view);
	KUNIT_EXPECT_STREQ(test, c.first, "");
	s->ev = ev;
	s->inplace = h->inplace;
	if (s->inplace) {
		u64 was = s->len;

		s->is = content(test, dev, s->inplace, &s->len);
		KUNIT_EXPECT_EQ(test, was, s->len);
	}
	h->n++;
}

static void on_commit(struct ws *s, void *ctx)
{
	state_add(ctx, s->ov, refs_wdev_nevents(s->rec));
}

/* The operations until the next commit write in place in @path */
static void in_place(struct hist *h, struct ws *s, const char *path)
{
	h->inplace = path;
	if (path)
		h->st[h->n].was = content(h->test, s->ov, path, &h->st[h->n].len);
}

static void hist_put(struct hist *h)
{
	while (h->n--) {
		free(h->st[h->n].text);
		free(h->st[h->n].need);
		free(h->st[h->n].was);
		free(h->st[h->n].is);
	}
}

/* ---- the cuts ---- */

/*
 * The first @n events, without event @skip, and of the last one only @keep
 * bytes
 */
static struct refs_dev *cut_one(struct kunit *test, const struct refs_wdev *rec,
				struct refs_dev *base, u32 n, u32 skip, u64 keep)
{
	struct refs_dev *out;
	u32 i;

	KUNIT_ASSERT_EQ(test, ws_ov_create(base, &out), 0);
	for (i = 0; i < n; i++) {
		const struct refs_wev *e = refs_wdev_event(rec, i);
		u64 len = e->len;

		if (e->kind != REFS_WEV_WRITE || i == skip)
			continue;
		if (i == n - 1 && keep < len)
			len = keep;
		if (len)
			KUNIT_ASSERT_EQ(test, refs_dev_write(out, e->off,
							     refs_wdev_data(rec, e), len), 0);
	}
	return out;
}

/* Is @text the listing @want but for the hash of the data of @path */
static bool text_but(const char *text, const char *want, const char *path)
{
	static const char sha[] = "\"sha256\":\"";
	char key[300];
	const char *p;
	size_t at;

	snprintf(key, sizeof(key), "{\"path\":\"%s\"", path + 1);
	p = strstr(want, key);
	p = p ? strstr(p, sha) : NULL;
	if (!p || strlen(text) != strlen(want))
		return false;
	at = (size_t)(p - want) + sizeof(sha) - 1;
	return !memcmp(text, want, at) && !strcmp(text + at + 64, want + at + 64);
}

struct tally {
	u32 cuts;
	u32 mixed;	/* with old and new bytes in one file */
};

/* Is every entry of listing @was in @is, unchanged and in the same order */
static bool text_in(const char *was, const char *is)
{
	static const char key[] = "{\"path\":";
	const char *next, *at;
	size_t n;

	for (was = strstr(was, key); was; was = next) {
		next = strstr(was + 1, key);
		n = next ? (size_t)(next - was) - 1 : strcspn(was, "\n") - 2;
		at = memmem(is, strlen(is), was, n);
		if (!at)
			return false;
		is = at + n;
	}
	return true;
}

/* Both slots clean, one clock apart (F-V1X-048 (d)), and the rules hold */
static void clean_end(struct kunit *test, struct refs_dev *dev, u64 clock)
{
	struct refs_volume *vol;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_EXPECT_FALSE(test, refs_w1x_dirty(vol));
	KUNIT_EXPECT_EQ(test, vol->ck.other_clock + 1, vol->ck.clock);
	KUNIT_EXPECT_GT(test, vol->ck.clock, clock);
	refs_volume_close(vol);
}

/*
 * CR-6: the volume after a cut, whose listing is @text, is taken and written:
 * nothing it had is lost, and the unmount leaves it clean
 */
static void write_again(struct kunit *test, struct hist *h, struct refs_dev *cut,
			const char *text, u64 clock, const char *what, u32 n)
{
	static const struct ws_op ops[] = {
		{ .kind = WS_MKDIR, .path = "/again", .seed = "1", .via = -1 },
		{ .kind = WS_CREATE, .path = "/again/a", .a = 70000, .seed = "1",
		  .via = -1 },
		{ .kind = WS_COMMIT },
		{ .kind = WS_DELETE, .path = "/again/a", .seed = "1", .via = -1 },
		{ .kind = WS_CREATE, .path = "/again/b", .a = 300, .seed = "2",
		  .via = -1 },
	};
	struct ws *s = calloc(1, sizeof(*s));
	char msg[REFS_WGATE_MSG_LEN] = "", *is = NULL;
	struct refs_dev *view;
	struct ws_check c;
	size_t len = 0;
	FILE *f;
	u32 i;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, s);
	h->agains++;
	ret = ws_start(s, cut, 0, msg, sizeof(msg));
	if (ret)
		printf("        # %s after %u events, mounted again: %d %s\n",
		       what, n, ret, msg);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s->rec), 0);
	for (i = 0; i < ARRAY_SIZE(ops); i++)
		KUNIT_ASSERT_EQ(test, ops[i].kind == WS_COMMIT ? ws_commit(s) :
						ws_do(s, &ops[i]), 0);
	KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	f = open_memstream(&is, &len);
	ws_check_dev(view, f, true, &c);
	fclose(f);
	if (c.first[0] || !text_in(text, is))
		printf("        # %s after %u events, written again: %s\n", what, n,
		       c.first);
	KUNIT_EXPECT_STREQ(test, c.first, "");
	KUNIT_EXPECT_EQ(test, c.errors, 0);
	KUNIT_EXPECT_EQ(test, c.read_errors, 0);
	KUNIT_EXPECT_TRUE(test, text_in(text, is));
	KUNIT_EXPECT_NOT_NULL(test, strstr(is, "\"again/b\""));
	clean_end(test, view, clock);
	free(is);
	refs_dev_put(view);
	ws_free(s);
	free(s);
}

/*
 * The volume @cut after @n events: @lo is the newest state that was flushed,
 * the next one is there too when its checkpoint was written (@hi). @what for
 * the message.
 */
static void cut_ok(struct kunit *test, struct hist *h, struct refs_dev *cut,
		   u32 lo, u32 hi, bool closing, const char *what, u32 n,
		   struct tally *t)
{
	struct refs_volume *vol;
	struct refs_dev *view;
	const struct state *s, *next;
	struct ws_check c;
	bool ok, unclean;
	char *text = NULL;
	size_t len = 0;
	u64 clock;
	FILE *f;
	u32 k;

	t->cuts++;
	KUNIT_ASSERT_EQ(test, ws_view_create(cut, &view), 0);
	f = open_memstream(&text, &len);
	ws_check_dev(view, f, true, &c);
	fclose(f);
	KUNIT_ASSERT_EQ(test, refs_volume_open(view, NULL, &vol), 0);
	clock = vol->ck.clock;
	unclean = vol->ck.unclean;
	refs_volume_close(vol);
	refs_dev_put(view);
	for (k = lo; k < hi && h->st[k].clock != clock; k++)
		;
	s = &h->st[k];
	next = k + 1 < h->n ? s + 1 : NULL;
	/* the unmount writes the last state again, with the clean mark */
	ok = s->clock == clock || (closing && clock > s->clock);
	KUNIT_EXPECT_EQ(test, unclean,
			s->clock == clock && (k || h->first_unclean));
	if (ok && strcmp(text, s->text)) {
		ok = next && next->inplace && text_but(text, s->text, next->inplace);
		if (ok) {
			u8 *is = content(test, cut, next->inplace, &clock);
			u64 i;

			ok = clock == next->len;
			for (i = 0; ok && i < clock; i++)
				ok = is[i] == next->was[i] || is[i] == next->is[i];
			free(is);
			t->mixed++;
		}
	}
	if (c.first[0] || c.errors || c.read_errors || !ok)
		printf("        # %s after %u events: state %u to %u, is %u: %s\n",
		       what, n, lo, hi, k, c.first);
	KUNIT_EXPECT_STREQ(test, c.first, "");
	KUNIT_EXPECT_EQ(test, c.errors, 0);
	KUNIT_EXPECT_EQ(test, c.read_errors, 0);
	KUNIT_EXPECT_TRUE(test, ok);
	if (h->again && t->cuts % h->again == 0)
		write_again(test, h, cut, text, s->clock, what, n);
	free(text);
}

static void cuts_ok(struct kunit *test, struct hist *h, struct ws *s,
		    struct refs_dev *base, struct tally *t)
{
	static const struct { int loss; u32 sector; const char *what; } how[] = {
		{ WS_LOSS_NONE, 0, "all" }, { WS_LOSS_DROP, 0, "some lost" },
		{ WS_LOSS_TEAR, 512, "torn at 512" },
		{ WS_LOSS_TEAR, 4096, "torn at 4096" } };
	u32 n, i, k, lo = 0, hi = 0, flushed = 0, nev = refs_wdev_nevents(s->rec);
	/* the first write to a slot is a copy of the state found (FR-009) */
	bool copy = h->dirty && h->n > 1;
	struct refs_dev *cut;

	for (n = 0; n <= nev; n++) {
		const struct refs_wev *e = n ? refs_wdev_event(s->rec, n - 1) : NULL;
		bool closing = n > h->st[h->n - 1].ev;

		if (e && e->kind == REFS_WEV_FLUSH) {
			flushed = n;
			lo = hi;
		} else if (e && hi + 1 < h->n && (e->off / BS == h->slot[0] ||
						  e->off / BS == h->slot[1])) {
			hi += !copy;
			copy = false;
		}
		for (k = 0; k < ARRAY_SIZE(how); k++) {
			KUNIT_ASSERT_EQ(test, ws_cut(s->rec, base, n, n + 1,
						     how[k].loss, how[k].sector,
						     &cut), 0);
			cut_ok(test, h, cut, how[k].loss ? lo : hi, hi, closing,
			       how[k].what, n, t);
			refs_dev_put(cut);
		}
		if (!e || e->kind == REFS_WEV_FLUSH)
			continue;
		for (i = flushed; i + 1 < n; i++) {
			cut = cut_one(test, s->rec, base, n, i, e->len);
			cut_ok(test, h, cut, lo, hi, closing, "one lost", n, t);
			refs_dev_put(cut);
		}
		for (k = 1; k < 4; k++) {
			u64 keep = e->len * k / 4 / 512 * 512;

			cut = cut_one(test, s->rec, base, n, nev, keep);
			cut_ok(test, h, cut, lo, hi, closing, "the last torn", n, t);
			refs_dev_put(cut);
		}
	}
	KUNIT_EXPECT_EQ(test, hi, h->n - 1);
}

/* ---- what is written over ---- */

struct reuse {
	u32 whole;	/* blocks of clusters nothing is in any more */
	u32 kept;	/* and of clusters with other blocks in use */
};

/*
 * No write goes to a page the newest flushed checkpoint needs, but for the
 * other checkpoint slot (CR-5). Blocks an older state needed and that one does
 * not are counted as they come back into use.
 */
static void writes_ok(struct kunit *test, struct hist *h, struct ws *s,
		      struct reuse *u)
{
	u8 *old = calloc(1, h->blocks + PER_CLUSTER);
	u32 i, j, k = 0;
	u64 b;

	KUNIT_ASSERT_NOT_NULL(test, old);
	for (i = 0; i < h->st[h->n - 1].ev; i++) {
		const struct refs_wev *e = refs_wdev_event(s->rec, i);
		const u8 *need;

		if (k + 1 < h->n && i >= h->st[k + 1].ev) {
			for (b = 0; b < h->blocks; b++)
				old[b] |= h->st[k].need[b];
			k++;
		}
		if (e->kind != REFS_WEV_WRITE)
			continue;
		need = h->st[k].need;
		for (b = e->off / BS; b <= (e->off + e->len - 1) / BS; b++) {
			bool other = false;

			if (b == h->slot[0] || b == h->slot[1])
				continue;
			if (need[b] & NEED_META)
				printf("        # event %u writes page 0x%llx of state %u\n",
				       i, (unsigned long long)b, k);
			KUNIT_EXPECT_FALSE(test, need[b] & NEED_META);
			if (need[b] || !old[b])
				continue;
			for (j = 0; j < PER_CLUSTER; j++)
				other |= !!need[b / PER_CLUSTER * PER_CLUSTER + j];
			u->kept += other;
			u->whole += !other;
			old[b] = 0;
		}
	}
	free(old);
}

/* ---- a session ---- */

static u32 entries(const char *text)
{
	u32 n = 0;

	while ((text = strstr(text, "{\"path\":"))) {
		text++;
		n++;
	}
	return n;
}

/* False: the volume has too much on it to list each state */
static bool begin(struct kunit *test, struct hist *h, struct ws *s,
		  const struct vol *v)
{
	char msg[REFS_WGATE_MSG_LEN] = "";

	memset(h, 0, sizeof(*h));
	memset(s, 0, sizeof(*s));
	h->test = test;
	state_add(h, v->dev, 0);
	if (!v->built && entries(h->st[0].text) > MAX_ENTRIES) {
		hist_put(h);
		return false;
	}
	KUNIT_ASSERT_EQ(test, ws_start(s, v->dev, 0, msg, sizeof(msg)), 0);
	s->content = ws_lab_bytes;
	s->on_commit = on_commit;
	s->ctx = h;
	return true;
}

static void op(struct kunit *test, struct ws *s, struct ws_op o)
{
	int ret;

	if (!o.seed)
		o.seed = "1";
	o.via = -1;
	ret = ws_do(s, &o);
	if (ret)
		printf("        # kind %d of %s: %d\n", o.kind, o.path, ret);
	KUNIT_ASSERT_EQ(test, ret, 0);
}

#define OP(k, p, ...)	op(test, s, (struct ws_op){ .kind = WS_##k, .path = p, \
						    ##__VA_ARGS__ })
#define COMMIT()	KUNIT_ASSERT_EQ(test, ws_commit(s), 0)

static void finish(struct kunit *test, struct hist *h, struct ws *s,
		   const struct vol *v, struct tally *t, struct reuse *u)
{
	KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
	writes_ok(test, h, s, u);
	/* all of them of short runs: w1x_cut_dirty() */
	h->again = v->built ? 9 : 97;
	cuts_ok(test, h, s, v->dev, t);
	printf("        # %s: %u commits, %u writes, %u cuts (%u mixed), %u written again\n",
	       v->name, h->n - 1, refs_wdev_nevents(s->rec), t->cuts, t->mixed,
	       h->agains);
	printf("        # used again: %u blocks of free clusters, %u of kept ones\n",
	       u->whole, u->kept);
	ws_free(s);
	hist_put(h);
}

/* Does the volume have named streams: 1.2 */
static bool is_12(const struct ws *s)
{
	return refs_wver_key(s->w.tx->pc->v) == REFS_WVER_12;
}

/* Every kind of operation, a commit after each */
static void sequence(struct kunit *test, struct ws *s, struct hist *h)
{
	char p[64];
	u32 i;

	OP(MKDIR, "/cut");
	OP(MKDIR, "/cut/a");
	OP(MKDIR, "/cut/b");
	COMMIT();
	OP(MKDIR, "/cut/a/low");
	for (i = 0; i < MANY; i++) {
		snprintf(p, sizeof(p), "/cut/f%02u", i * 7 % MANY);
		OP(CREATE, p, .a = i % 5 == 1 ? 1000 * i : 0);
	}
	COMMIT();
	OP(CREATE, "/cut/data", .a = 200000);
	COMMIT();
	OP(APPEND, "/cut/data", .a = 3000);
	OP(APPEND, "/cut/f01", .a = 100);
	COMMIT();
	OP(APPEND, "/cut/data", .a = 150000);
	COMMIT();
	in_place(h, s, "/cut/data");
	OP(WRITE, "/cut/data", .a = 1000, .b = 90000, .seed = "2");
	COMMIT();
	in_place(h, s, "/cut/data");
	OP(WRITE, "/cut/data", .a = 0, .b = 353000, .seed = "3");
	COMMIT();
	in_place(h, s, NULL);
	OP(TRUNC, "/cut/data", .a = 70000);
	COMMIT();
	OP(TRUNC, "/cut/data", .a = 400000);
	COMMIT();
	OP(FALLOC, "/cut/f02", .a = 300000);
	COMMIT();
	OP(WRITE, "/cut/f02", .a = 250000, .b = 100);
	COMMIT();
	OP(TRUNC, "/cut/f02", .a = 0);
	COMMIT();
	OP(RENAME, "/cut/f03", .dst = "/cut/a longer name than it was");
	COMMIT();
	OP(RENAME, "/cut/f04", .dst = "/cut/F04");
	COMMIT();
	OP(RENAME, "/cut/data", .dst = "/cut/a/data");
	OP(RENAME, "/cut/f05", .dst = "/cut/b/other");
	COMMIT();
	OP(RENAME, "/cut/f06", .dst = "/cut/f07");
	COMMIT();
	OP(RENAME, "/cut/b/other", .dst = "/cut/a/data");
	COMMIT();
	OP(SETTIME, "/cut/f08", .a = WS_CLOCK_BASE + 5, .b = WS_CLOCK_BASE + 6);
	OP(ATTRIB, "/cut/f09", .a = 0x22);
	OP(SETATTR, "/cut/f10", .a = 1);
	OP(ATTRIB, "/cut/b", .a = 2);
	COMMIT();
	OP(SPARSE, "/cut/holes", .a = 500000, .seed = "4", .zeros = "65536,262144");
	COMMIT();
	OP(CREATE, "/cut/punched", .a = 400000);
	OP(SPFLAG, "/cut/punched", .a = 1);
	COMMIT();
	OP(PUNCH, "/cut/punched", .a = 65536, .b = 196608);
	COMMIT();
	if (is_12(s)) {
		OP(XSET, "/cut/f11", .stream = "small", .a = 100);
		COMMIT();
		OP(XSET, "/cut/f11", .stream = "large", .a = 100000);
		COMMIT();
		OP(XSET, "/cut/f11", .stream = "small", .a = 9000, .seed = "5");
		COMMIT();
		OP(RENAME, "/cut/f11", .dst = "/cut/b/f11");
		COMMIT();
		OP(XDEL, "/cut/b/f11", .stream = "large");
		COMMIT();
		OP(DELETE, "/cut/b/f11");
		COMMIT();
	}
	OP(RENAME, "/cut/a/low", .dst = "/cut/a/deep");
	COMMIT();
	OP(RENAME, "/cut/a/deep", .dst = "/cut/b/low");
	COMMIT();
	OP(MKDIR, "/cut/c");
	COMMIT();
	OP(RENAME, "/cut/b/low", .dst = "/cut/c");
	COMMIT();
	/* a folder that is kept for a file that left it */
	OP(CREATE, "/cut/c/left", .a = 5000);
	COMMIT();
	OP(RENAME, "/cut/c/left", .dst = "/cut/left");
	COMMIT();
	OP(RMDIR, "/cut/c");
	COMMIT();
	OP(DELETE, "/cut/left");
	COMMIT();
	for (i = 12; i < MANY; i++) {
		snprintf(p, sizeof(p), "/cut/f%02u", i);
		OP(DELETE, p);
		if (i % 8 == 7)
			COMMIT();
	}
	OP(DELETE, "/cut/holes");
	OP(DELETE, "/cut/punched");
	OP(DELETE, "/cut/a/data");
	COMMIT();
	OP(RMDIR, "/cut/a");
	OP(RMDIR, "/cut/b");
	COMMIT();
}

static void w1x_cut_sequence(struct kunit *test)
{
	struct hist *h = calloc(1, sizeof(*h));
	struct ws *s = calloc(1, sizeof(*s));
	struct vol v[MAX_VOLS];
	u32 nv, i;

	KUNIT_ASSERT_TRUE(test, h && s);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		struct tally t = {};
		struct reuse u = {};

		if (!begin(test, h, s, &v[i]))
			continue;
		sequence(test, s, h);
		finish(test, h, s, &v[i], &t, &u);
		KUNIT_EXPECT_GT(test, t.mixed, 0);
		KUNIT_EXPECT_GT(test, u.whole, 0);
		KUNIT_EXPECT_GT(test, u.kept, 0);
	}
	free(h);
	free(s);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

#define FEW		10	/* clusters file data finds free */
#define ROUNDS		6

/* So much is held back that data finds at most FEW clusters */
static void leave_few(struct kunit *test, struct ws *s)
{
	u64 pages = refs_w1x_free_pages(s->w.al1);

	KUNIT_ASSERT_TRUE(test, pages > FEW);
	s->w.margin = pages - FEW;
	refs_w1x_set_keep(s->w.al1, REFS_WVER_11, s->w.margin);
}

/*
 * Free, allocate, cut (CR-5). Clusters: a file goes and one takes its place
 * that has no room elsewhere, so the writer has to commit in between, and
 * must not use the clusters before that checkpoint is flushed. Blocks: files
 * come and go in one folder, so its pages move about in its clusters.
 */
static void w1x_cut_reuse(struct kunit *test)
{
	struct hist *h = calloc(1, sizeof(*h));
	struct ws *s = calloc(1, sizeof(*s));
	struct vol v[MAX_VOLS];
	u32 nv, i, k, n;

	KUNIT_ASSERT_TRUE(test, h && s);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		const u64 size = (FEW - 4) * PER_CLUSTER * (u64)BS;
		struct tally t = {};
		struct reuse u = {};
		char p[2][32];

		if (!begin(test, h, s, &v[i]))
			continue;
		OP(MKDIR, "/cut");
		for (k = 0; k < 8; k++) {
			snprintf(p[0], sizeof(p[0]), "/cut/p%u", k);
			OP(CREATE, p[0]);
		}
		COMMIT();
		leave_few(test, s);
		OP(CREATE, "/cut/0", .a = size);
		COMMIT();
		for (k = 0; k < ROUNDS; k++) {
			snprintf(p[0], sizeof(p[0]), "/cut/%u", k);
			snprintf(p[1], sizeof(p[1]), "/cut/%u", k + 1);
			n = h->n;
			OP(DELETE, p[0]);
			KUNIT_EXPECT_EQ(test, h->n, n);
			OP(CREATE, p[1], .a = size, .seed = p[1]);
			/* the delete had to be flushed first */
			KUNIT_EXPECT_TRUE(test, h->n > n);
			COMMIT();
			snprintf(p[0], sizeof(p[0]), "/cut/p%u", k);
			OP(DELETE, p[0]);
			COMMIT();
		}
		finish(test, h, s, &v[i], &t, &u);
		/* the same clusters each time, for want of others */
		KUNIT_EXPECT_GT(test, u.whole, (ROUNDS - 1) * (u32)(size / BS) / 2);
		KUNIT_EXPECT_GT(test, u.kept, 0);
	}
	free(h);
	free(s);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- what stops in the middle ---- */

#define O(k, p, ...)	{ .kind = WS_##k, .path = p, .seed = "1", .via = -1, \
			  ##__VA_ARGS__ }

/* What the operations below work on, made while there is room */
static const struct ws_op stock[] = {
	O(MKDIR, "/s"), O(MKDIR, "/s/a"), O(MKDIR, "/s/b"), O(MKDIR, "/s/c"),
	O(MKDIR, "/s/a/low"), O(MKDIR, "/s/kept"),
	O(CREATE, "/s/data", .a = 400000), O(CREATE, "/s/small", .a = 10),
	O(CREATE, "/s/other", .a = 70000), O(CREATE, "/s/kept/left", .a = 10),
	O(CREATE, "/s/holes", .a = 700000), O(CREATE, "/s/empty"),
	O(RENAME, "/s/kept/left", .dst = "/s/left"),
	O(CREATE, "/s/c/x"), O(CREATE, "/s/gone", .a = 100000),
	O(XSET, "/s/other", .stream = "one", .a = 100000),
	O(XSET, "/s/other", .stream = "two", .a = 100000),
	O(XSET, "/s/other", .stream = "three", .a = 9000),
};

/* Changes a volume without room is asked for, each on its own */
static const struct ws_op asked[] = {
	O(WRITE, "/s/data", .a = 1000, .b = 90000),
	O(APPEND, "/s/data", .a = 100), O(APPEND, "/s/data", .a = 200000),
	O(TRUNC, "/s/data", .a = 100000), O(TRUNC, "/s/data", .a = 900000),
	O(WRITE, "/s/data", .a = 800000, .b = 10),
	O(SPFLAG, "/s/holes", .a = 1), O(PUNCH, "/s/holes", .a = 65536, .b = 65536),
	O(PUNCH, "/s/holes", .a = 196608, .b = 65536),
	O(PUNCH, "/s/holes", .a = 327680, .b = 65536),
	O(PUNCH, "/s/holes", .a = 458752, .b = 65536),
	O(WRITE, "/s/holes", .a = 70000, .b = 10),
	O(CREATE, "/s/new"), O(MKDIR, "/s/newdir"),
	O(SETTIME, "/s/small", .a = WS_CLOCK_BASE, .b = WS_CLOCK_BASE + 7),
	O(ATTRIB, "/s/b", .a = 2),
	O(XSET, "/s/small", .stream = "one", .a = 3000),
	O(XSET, "/s/small", .stream = "large", .a = 120000),
	O(XSET, "/s/small", .stream = "large", .a = 60000),
	O(RENAME, "/s/small", .dst = "/s/a name of another length"),
	O(RENAME, "/s/a name of another length", .dst = "/s/a/small"),
	O(XDEL, "/s/a/small", .stream = "large"),
	O(XDEL, "/s/other", .stream = "two"),
	O(RENAME, "/s/other", .dst = "/s/empty"),
	O(RENAME, "/s/empty", .dst = "/s/c/x"),
	O(RENAME, "/s/a/low", .dst = "/s/b"), O(RENAME, "/s/b", .dst = "/s/a/low"),
	O(RMDIR, "/s/kept"), O(DELETE, "/s/left"), O(DELETE, "/s/gone"),
	O(DELETE, "/s/a/small"), O(DELETE, "/s/holes"), O(DELETE, "/s/data"),
	O(DELETE, "/s/c/x"), O(RMDIR, "/s/c"), O(RMDIR, "/s/a/low"), O(RMDIR, "/s/a"),
};

static bool open_stock(struct kunit *test, struct ws *s, const struct vol *v)
{
	char msg[128] = "";
	u32 i;
	int ret;

	memset(s, 0, sizeof(*s));
	ret = ws_start(s, v->dev, 0, msg, sizeof(msg));
	/* a volume with a change journal is not written yet */
	if (ret == -EOPNOTSUPP && !v->built)
		return false;
	KUNIT_ASSERT_EQ(test, ret, 0);
	s->content = ws_lab_bytes;
	if (refs_w1x_free_data(s->w.al1) < 64)
		return false;
	for (i = 0; i < ARRAY_SIZE(stock); i++) {
		ret = ws_do(s, &stock[i]);
		if (stock[i].kind != WS_XSET || is_12(s))
			KUNIT_ASSERT_EQ(test, ret, 0);
		else
			KUNIT_ASSERT_EQ(test, ret, -EOPNOTSUPP);
	}
	COMMIT();
	return true;
}

#define CROWD		90

/* Names that grow until leaves split, then go: step @k of 2 * CROWD */
static int crowd(struct ws *s, u32 k)
{
	char p[32], l[160];
	struct ws_op o = O(RENAME, p, .dst = l);
	int n;

	snprintf(p, sizeof(p), "/s/m%02u", k % CROWD);
	n = snprintf(l, sizeof(l), "%s ", p);
	memset(l + n, 'l', 120);
	l[n + 120] = 0;
	if (k >= CROWD)
		o = (struct ws_op)O(DELETE, l);
	return ws_do(s, &o);
}

/* The volume of a session that is not going on: whole, whatever happened */
static void still_whole(struct kunit *test, struct ws *s, const char *what, u32 k,
			u32 n)
{
	struct ws_check c;

	KUNIT_ASSERT_EQ(test, ws_check_dev(s->ov, NULL, true, &c), 0);
	if (c.first[0])
		printf("        # %s %u, %u: %s\n", what, k, n, c.first);
	KUNIT_EXPECT_STREQ(test, c.first, "");
	KUNIT_EXPECT_EQ(test, c.errors, 0);
	KUNIT_EXPECT_EQ(test, c.read_errors, 0);
}

#define TIGHT		24	/* clusters left, from 0 on */

/*
 * A volume with no more than a few clear clusters: each change is done or
 * refused for want of room before its first page changed. One that begins and
 * finds no room for a later page would stop the writer for the mount
 * (refs_wsess_done()), and lose what is not committed. With a commit after
 * each change, after a few and at the end only.
 */
static void w1x_cut_tight(struct kunit *test)
{
	static const u32 every[] = { 1, 7, 1000 };
	struct ws *s = calloc(1, sizeof(*s));
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k, e, done, full;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		done = 0;
		full = 0;
		for (k = 0; k < TIGHT * ARRAY_SIZE(every); k++) {
			struct refs_w1x_alloc *a;
			u64 at, left = k / ARRAY_SIZE(every);
			u32 got;
			int ret;

			if (!open_stock(test, s, &v[i])) {
				ws_free(s);
				break;
			}
			for (j = 0; j < CROWD; j++) {
				char p[32];

				snprintf(p, sizeof(p), "/s/m%02u", j);
				OP(CREATE, p);
			}
			COMMIT();
			/* nobody's clusters: a leak, which is no error */
			a = s->w.al1;
			while (refs_w1x_free_pages(a) > left) {
				u64 n = refs_w1x_free_pages(a) - left;

				ret = refs_w1x_data_take(a, 1, n < 1024 ? (u32)n : 1024,
							 &at, &got);
				KUNIT_ASSERT_EQ(test, ret, 0);
			}
			for (j = 0; j < ARRAY_SIZE(asked) + 2 * CROWD; j++) {
				e = every[k % ARRAY_SIZE(every)];
				ret = j < 2 * CROWD ? crowd(s, j) :
						      ws_do(s, &asked[j - 2 * CROWD]);
				done += !ret;
				full += ret == -ENOSPC;
				if (s->w.poisoned)
					printf("        # %s: %u clusters, change %u: %d\n",
					       v[i].name, (u32)left, j, ret);
				KUNIT_ASSERT_FALSE(test, s->w.poisoned);
				if (j % e == e - 1)
					COMMIT();
			}
			KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
			still_whole(test, s, "clusters and commits", (u32)left, k % 3);
			ws_free(s);
		}
		printf("        # %s: %u done, %u refused\n", v[i].name, done, full);
		if (k) {
			KUNIT_EXPECT_GT(test, done, 0);
			KUNIT_EXPECT_GT(test, full, 0);
		}
	}
	free(s);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * No memory, at one place after the other: a change is refused with nothing
 * changed, or it stops the writer and the volume is what the last commit made
 * it
 */
static void w1x_cut_nomem(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k, n, stopped, refused;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv && v[i].built; i++) {
		stopped = 0;
		refused = 0;
		for (j = 0; j < ARRAY_SIZE(asked); j++) {
			bool open = false;
			int ret = -ENOMEM;
			u64 was = 0;

			for (n = 0; ret; n += 1 + n / 3) {
				if (!open) {
					open_stock(test, s, &v[i]);
					for (k = 0; k < j; k++)
						ws_do(s, &asked[k]);
					COMMIT();
					was = ws_fingerprint(s);
					open = true;
				}
				refs_user_fail_alloc_after((int)n);
				ret = ws_do(s, &asked[j]);
				refs_user_fail_alloc_after(-1);
				if (!ret)
					break;
				if (s->w.poisoned) {
					stopped++;
					still_whole(test, s, "no memory", j, n);
					ws_free(s);
					open = false;
					continue;
				}
				/* data comes in several changes */
				if (asked[j].kind != WS_WRITE && asked[j].kind != WS_APPEND)
					KUNIT_EXPECT_EQ(test, ws_fingerprint(s), was);
				/* a stream on 1.1: never */
				if (ret == -EOPNOTSUPP || ret == -ENODATA)
					break;
				refused++;
			}
			if (!open)
				continue;
			KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
			still_whole(test, s, "no memory, end", j, n);
			ws_free(s);
		}
		printf("        # %s: %u times refused, %u times stopped\n", v[i].name,
		       refused, stopped);
	}
	free(s);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * A write or a flush that fails, at one place after the other: the mount takes
 * no more changes and writes nothing more, also not at the unmount, and the
 * volume is that of the last commit, or of the one that was being written
 */
static void w1x_cut_fail(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	struct vol v[MAX_VOLS];
	u32 nv, i, j, k, stock_ev;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv; i++) {
		bool hit = true;
		u32 runs = 0;

		for (k = 0; hit; k += 1 + k / 40) {
			int ret = 0;
			u32 nev;

			if (!open_stock(test, s, &v[i])) {
				ws_free(s);
				break;
			}
			stock_ev = refs_wdev_nevents(s->rec);
			refs_wdev_fail_at(s->rec, stock_ev + k);
			for (j = 0; j < ARRAY_SIZE(asked) && !s->w.poisoned; j++) {
				ret = ws_do(s, &asked[j]);
				if (!s->w.poisoned)
					ret = ws_commit(s);
			}
			nev = refs_wdev_nevents(s->rec);
			if (s->w.poisoned) {
				KUNIT_EXPECT_EQ(test, ret, -EIO);
				ret = ws_do(s, &asked[ARRAY_SIZE(asked) - 1]);
				KUNIT_EXPECT_TRUE(test, ret == -EROFS || ret == -ENOTEMPTY);
				KUNIT_EXPECT_NE(test, ws_finish(s), 0);
				KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s->rec), nev);
				hit = true;
			} else {
				/* the last places are in the unmount */
				ret = ws_finish(s);
				hit = s->rec->count > stock_ev + k;
				KUNIT_EXPECT_EQ(test, ret, hit ? -EIO : 0);
			}
			runs += hit;
			still_whole(test, s, "failed write", k, j);
			ws_free(s);
		}
		printf("        # %s: %u places\n", v[i].name, runs);
	}
	free(s);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/* ---- volumes that were not shut down cleanly (T097, CR-6) ---- */

/* A little of everything that takes and gives back, a commit after each */
static void short_run(struct kunit *test, struct ws *s, const char *dir)
{
	char p[3][32];

	snprintf(p[0], sizeof(p[0]), "/%s", dir);
	snprintf(p[1], sizeof(p[1]), "/%s/one", dir);
	snprintf(p[2], sizeof(p[2]), "/%s/two", dir);
	OP(MKDIR, p[0]);
	OP(CREATE, p[1], .a = 200000);
	COMMIT();
	OP(APPEND, p[1], .a = 90000);
	OP(CREATE, p[2], .a = 100);
	COMMIT();
	OP(DELETE, p[1]);
	COMMIT();
	OP(RENAME, p[2], .dst = p[1]);
	OP(CREATE, p[2], .a = 70000);
	COMMIT();
}

/* What a volume is found like */
enum found {
	F_NO_PAYLOAD,		/* the mark, two good slots */
	F_TORN,			/* the mark, the last write torn */
	F_TORN_FIRST,		/* the first write after a clean dismount torn */
	F_TORN_LAST,		/* the second one of a dismount torn */
	F_NFOUND
};

static const char * const found_name[F_NFOUND] = {
	"no payload", "torn", "the first commit torn", "the last dismount torn"
};

/* @v after a session that was cut so */
static struct refs_dev *found(struct kunit *test, const struct vol *v,
			      enum found how)
{
	struct ws *s = calloc(1, sizeof(*s));
	char msg[REFS_WGATE_MSG_LEN] = "";
	struct refs_dev *out;
	u64 slot[2];
	u32 i, n = 0, nslot = 0, want;

	KUNIT_ASSERT_NOT_NULL(test, s);
	KUNIT_ASSERT_EQ(test, ws_start(s, v->dev, 0, msg, sizeof(msg)), 0);
	slot[0] = s->w.vol->sb.ckpt_lcn[0];
	slot[1] = s->w.vol->sb.ckpt_lcn[1];
	short_run(test, s, "before");
	KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
	/* the first, the third or the last write to a slot */
	want = how == F_TORN_FIRST ? 1 : how == F_TORN_LAST ? ~0u : 3;
	for (i = 0; i < refs_wdev_nevents(s->rec) && nslot < want; i++) {
		const struct refs_wev *e = refs_wdev_event(s->rec, i);

		if (e->kind != REFS_WEV_WRITE ||
		    (e->off / BS != slot[0] && e->off / BS != slot[1]))
			continue;
		nslot++;
		n = i + 1;
	}
	/* torn: the new clock with the old checksum */
	KUNIT_ASSERT_NE(test, n, 0);
	out = cut_one(test, s->rec, v->dev, n, REFS_WDEV_NEVER,
		      how == F_NO_PAYLOAD ? BS : 0x60);
	ws_free(s);
	free(s);
	return out;
}

/*
 * Before the first take the other slot gets the checkpoint that was found
 * (FR-009): flush, that block, flush, and nothing else has been written that is
 * not in place in what is found
 */
static void copy_first(struct kunit *test, struct hist *h, struct ws *s,
		       struct refs_dev *dev)
{
	u8 *b = malloc(BS), *c = malloc(BS);
	const struct refs_wev *e = NULL;
	struct refs_volume *vol;
	u32 i;

	KUNIT_ASSERT_TRUE(test, b && c);
	for (i = 0; i < refs_wdev_nevents(s->rec); i++) {
		e = refs_wdev_event(s->rec, i);
		if (e->kind != REFS_WEV_WRITE)
			continue;
		if (e->off / BS == h->slot[0] || e->off / BS == h->slot[1])
			break;
		KUNIT_EXPECT_NE(test, h->st[0].need[e->off / BS] & NEED_DATA, 0);
	}
	KUNIT_ASSERT_TRUE(test, i && i + 1 < refs_wdev_nevents(s->rec));
	KUNIT_EXPECT_EQ(test, refs_wdev_event(s->rec, i - 1)->kind, REFS_WEV_FLUSH);
	KUNIT_EXPECT_EQ(test, refs_wdev_event(s->rec, i + 1)->kind, REFS_WEV_FLUSH);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_EXPECT_EQ(test, e->off / BS, h->slot[1 - vol->ck.copy]);
	KUNIT_ASSERT_EQ(test, e->len, BS);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, vol->ck.lcn * BS, b, BS), 0);
	memcpy(c, refs_wdev_data(s->rec, e), BS);
	KUNIT_EXPECT_MEMEQ(test, b + 8, c + 8, 0x78);
	KUNIT_EXPECT_MEMEQ(test, b + 0x98, c + 0x98, BS - 0x98);
	KUNIT_EXPECT_EQ(test, refs_le64(c), h->slot[1 - vol->ck.copy]);
	refs_volume_close(vol);
	free(b);
	free(c);
}

/*
 * Volumes found in each state, written, and cut again at every place of that
 * second session, the copy of the checkpoint and the unmount included; every
 * cut of it is mounted and written a third time
 */
static void w1x_cut_dirty(struct kunit *test)
{
	struct hist *h = calloc(1, sizeof(*h));
	struct ws *s = calloc(1, sizeof(*s));
	struct vol v[MAX_VOLS];
	u32 nv, i, how;

	KUNIT_ASSERT_TRUE(test, h && s);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv * F_NFOUND; i++) {
		struct vol f = v[i / F_NFOUND];
		struct tally t = {};
		struct reuse u = {};
		u64 clock;

		how = i % F_NFOUND;
		f.dev = found(test, &v[i / F_NFOUND], how);
		if (!begin(test, h, s, &f)) {
			refs_dev_put(f.dev);
			continue;
		}
		KUNIT_EXPECT_TRUE(test, h->dirty);
		KUNIT_EXPECT_EQ(test, h->first_unclean,
				how == F_NO_PAYLOAD || how == F_TORN);
		clock = h->st[0].clock;
		/* in place first, for a file is there to write in */
		if (how == F_NO_PAYLOAD) {
			in_place(h, s, "/before/one");
			OP(WRITE, "/before/one", .a = 10, .b = 80, .seed = "9");
			COMMIT();
			in_place(h, s, NULL);
		}
		short_run(test, s, "after");
		h->again = f.built ? 1 : 7;
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		copy_first(test, h, s, f.dev);
		clean_end(test, s->ov, clock);
		writes_ok(test, h, s, &u);
		cuts_ok(test, h, s, f.dev, &t);
		printf("        # %s, %s: %u writes and flushes, %u cuts, %u written again\n",
		       f.name, found_name[how], refs_wdev_nevents(s->rec), t.cuts,
		       h->agains);
		ws_free(s);
		hist_put(h);
		refs_dev_put(f.dev);
	}
	free(h);
	free(s);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

/*
 * Mounted and unmounted with nothing changed: the mount writes nothing, the
 * unmount marks the volume clean, cut at every place of that as well
 */
static void w1x_cut_dirty_idle(struct kunit *test)
{
	struct hist *h = calloc(1, sizeof(*h));
	struct ws *s = calloc(1, sizeof(*s));
	struct vol v[MAX_VOLS];
	u32 nv, i, k;

	KUNIT_ASSERT_TRUE(test, h && s);
	refs_wver_test_old = true;
	nv = vols(test, v);
	for (i = 0; i < nv * F_NFOUND; i++) {
		static const int kind[] = { REFS_WEV_WRITE, REFS_WEV_FLUSH,
					    REFS_WEV_WRITE, REFS_WEV_FLUSH };
		struct vol f = v[i / F_NFOUND];
		struct tally t = {};
		u32 nev, w = 0;

		f.dev = found(test, &v[i / F_NFOUND], i % F_NFOUND);
		if (!begin(test, h, s, &f)) {
			refs_dev_put(f.dev);
			continue;
		}
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s->rec), 0);
		KUNIT_ASSERT_EQ(test, ws_finish(s), 0);
		nev = refs_wdev_nevents(s->rec);
		for (k = 0; k < nev; k++) {
			const struct refs_wev *e = refs_wdev_event(s->rec, k);

			/* a flush before the first write does no harm */
			if (!w && e->kind == REFS_WEV_FLUSH)
				continue;
			KUNIT_ASSERT_TRUE(test, w < ARRAY_SIZE(kind));
			KUNIT_EXPECT_EQ(test, (int)e->kind, kind[w++]);
		}
		KUNIT_EXPECT_EQ(test, w, (u32)ARRAY_SIZE(kind));
		clean_end(test, s->ov, h->st[0].clock);
		h->again = f.built ? 1 : 3;
		cuts_ok(test, h, s, f.dev, &t);
		ws_free(s);
		hist_put(h);
		refs_dev_put(f.dev);
	}
	free(h);
	free(s);
	vols_put(v, nv);
	refs_wver_test_old = false;
}

static struct kunit_case refs_w1x_cut_test_cases[] = {
	KUNIT_CASE(w1x_cut_dirty),
	KUNIT_CASE(w1x_cut_dirty_idle),
	KUNIT_CASE(w1x_cut_sequence),
	KUNIT_CASE(w1x_cut_reuse),
	KUNIT_CASE(w1x_cut_tight),
	KUNIT_CASE(w1x_cut_nomem),
	KUNIT_CASE(w1x_cut_fail),
	{}
};

static struct kunit_suite refs_w1x_cut_test_suite = {
	.name = "refs_w1x_cut",
	.test_cases = refs_w1x_cut_test_cases,
};

kunit_test_suite(refs_w1x_cut_test_suite);
