// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wlong_steps_test.c - folders with names up to 255 units through the
 * writer session (F-WR-095, F-WR-134 R-12, F-WR-138): make, rename and
 * move them on fresh mkfs.refs volumes of 3.4, 3.7 and 3.14 at 4 and
 * 64 KiB and on one upgraded from 3.4 to 3.7. After each step the strict
 * checker and a full read without error, and the same for a cut after every
 * write. The form of the folder's own record: one level when the name row
 * fits, else R-12's root over one leaf, which stays; 3.14 has one level only,
 * but takes a leaf from before an upgrade. Also a file whose first change
 * needs more extent rows than one level holds. Invented names only.
 * Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_alloc_load.h"
#include "refs_attr.h"
#include "refs_btree.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "refs_upgrade.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wver.h"
#include "tests/refs_wstep.h"

enum wl_vol {
	WL_34,
	WL_37,
	WL_37U,		/* 3.4 upgraded to 3.7 */
	WL_314,
	WL_314U
};

/* a volume of @ver and @size bytes at @path, which the caller removes */
static int wl_mkfs_size(const char *ver, u32 cs, const char *size, char *path,
			size_t plen)
{
	const char *tmp = getenv("TMPDIR");
	char err[512], csz[16];
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	const char *const argv[] = { "mkfs.refs", "-q", "-V", ver, "-c", csz,
				     "--size", size, path, NULL };
	int fd, ret;

	snprintf(csz, sizeof(csz), "%u", cs);
	snprintf(path, plen, "%s/wlong-XXXXXX", tmp ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		return -EIO;
	close(fd);
	unlink(path);
	ret = refs_mkfs_opts_parse(9, (char *const *)argv, &o, err, sizeof(err));
	if (!ret)
		ret = refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err));
	if (!ret) {
		in.minor = o.minor;
		in.target_bytes = t.bytes;
		in.cluster_size = o.cluster_size;
		in.sector_size = t.sector_size;
		in.min_containers = o.min_containers;
		ret = refs_mkfs_layout_compute(&in, &l);
		if (!ret) {
			o.no_check = true;
			ret = refs_mkfs_build(&o, &t, &l, err, sizeof(err));
			refs_mkfs_layout_free(&l);
		}
	}
	return ret;
}

static int wl_mkfs_at(const char *ver, u32 cs, char *path, size_t plen)
{
	return wl_mkfs_size(ver, cs, "1207959552", path, plen);
}

static int wl_mkfs(const char *ver, u32 cs, struct refs_dev **out)
{
	char path[4096];
	int ret = wl_mkfs_at(ver, cs, path, sizeof(path));

	if (!ret)
		ret = refs_filedev_open(path, out);
	unlink(path);
	return ret;
}

static int wl_do(struct ws *s, enum ws_kind k, const char *path,
		 const char *dst, u64 a)
{
	struct ws_op op = { .kind = k, .path = path, .dst = dst, .a = a,
			    .seed = "50", .via = -1 };

	return ws_do(s, &op);
}

/* @pre followed by @n times @c */
static const char *wl_name(char *buf, const char *pre, char c, u32 n)
{
	size_t l = strlen(pre);

	memcpy(buf, pre, l);
	memset(buf + l, c, n);
	buf[l + n] = 0;
	return buf;
}

/*
 * A 3.4 volume with the folders "/34" and "/yyy...", 200 long, upgraded to
 * 3.7 or 3.14: its folders keep the 0x38 name row (F-WR-125), the new ones
 * there get it too
 */
static void wl_upgraded(struct kunit *test, u8 to, u32 cs,
			struct refs_dev **out)
{
	struct refs_upg_opts o = { .to = to, .yes = true, .target = "img" };
	struct refs_upg_run r = { .opts = &o };
	char path[4096], up[4112], msg[512], y[300];
	char *text = calloc(1, 16384);
	struct refs_dev *dev = NULL;
	struct refs_upg_class c;
	struct ws s = {};

	KUNIT_ASSERT_NOT_NULL(test, text);
	KUNIT_ASSERT_EQ(test, wl_mkfs_at("3.4", cs, path, sizeof(path)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
	KUNIT_ASSERT_EQ(test, ws_start(&s, dev, 0, msg, sizeof(msg)), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/34", NULL, 0), 0);
	wl_name(y, "/", 'y', 200);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, y, NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, ws_finish(&s), 0);
	snprintf(up, sizeof(up), "%s-up", path);
	KUNIT_ASSERT_EQ(test, ws_ov_save(s.ov, path, up), 0);
	ws_free(&s);
	refs_dev_put(dev);
	unlink(path);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(up, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_upg_plan(dev, &o, false, &c, text, 16384, msg,
					    sizeof(msg)), 0);
	r.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_upg_apply(&r, &c, msg, sizeof(msg)), 0);
	refs_dev_put(dev);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(up, out), 0);
	unlink(up);
	free(text);
}

static void wl_good(struct kunit *test, struct refs_dev *dev, const char *what,
		    u32 n)
{
	struct ws_check c;

	ws_check_dev(dev, NULL, true, &c);
	KUNIT_EXPECT_TRUE(test, c.opened);
	KUNIT_EXPECT_TRUE(test, c.strict_run);
	KUNIT_EXPECT_EQ(test, c.errors, 0);
	KUNIT_EXPECT_EQ(test, c.read_errors, 0);
	if (!c.opened || c.errors || c.read_errors)
		printf("# %s %u: %s\n", what, n, c.first);
}

/* Commit, then check the image as it is */
static void wl_commit(struct kunit *test, struct ws *s, const char *what)
{
	struct refs_dev *v = NULL;

	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &v), 0);
	wl_good(test, v, what, 0);
	refs_dev_put(v);
}

/* A cut after each write of the session */
static void wl_cuts(struct kunit *test, struct ws *s, struct refs_dev *base,
		    const char *what)
{
	u32 n = refs_wdev_nevents(s->rec) + 1, i;
	u32 *pts = calloc(n, sizeof(*pts));

	KUNIT_ASSERT_NOT_NULL(test, pts);
	n = ws_points(s->rec, n, 1, pts);
	KUNIT_EXPECT_GT(test, n, 10);
	for (i = 0; i < n; i++) {
		struct refs_dev *cut = NULL;

		KUNIT_ASSERT_EQ(test, ws_cut(s->rec, base, pts[i], 1,
					     WS_LOSS_NONE, 512, &cut), 0);
		wl_good(test, cut, what, pts[i]);
		refs_dev_put(cut);
	}
	free(pts);
}

struct wl_rows {
	bool simple;	/* the key form of the record's schema */
	u16 type[8];
	u32 n;
};

static int wl_cb(void *ctx, const struct refs_row *row)
{
	struct wl_rows *w = ctx;
	struct refs_attr a;

	if (w->n >= ARRAY_SIZE(w->type) || row->key_len < 14)
		return -EINVAL;
	/* the 0x38 row of an upgraded volume: the type alone (F-WR-125) */
	if (!w->simple && refs_le16(row->key + 8) == 1)
		a.type = refs_le16(row->key + 12);
	else if (refs_attr_key(row->key + 8, row->key_len - 8, w->simple, &a))
		return -EINVAL;
	w->type[w->n++] = a.type;
	return 0;
}

/*
 * The own record of folder @path: its level @level, R-12's bytes when it is
 * 1, its rows in key order and @rows of them
 */
static void wl_form(struct kunit *test, struct ws *s, const char *path,
		    enum wl_vol k, u32 level)
{
	const bool n38 = k == WL_34 || k == WL_37U || k == WL_314U;
	const bool v14 = k == WL_314 || k == WL_314U;
	const u32 ih = REFS_REC_IHDR_OFF;
	struct refs_tree_info ti = {};
	struct refs_volume *vol = NULL;
	struct refs_dev *dev = NULL;
	struct refs_ns *ns = NULL;
	struct wl_rows w = {};
	struct refs_tree t = {};
	struct refs_recval rv;
	struct refs_entry e;
	u8 p16[1024], nb[1024];
	u16 i, n = strlen(path);

	for (i = 0; i < n; i++)
		refs_put_le16(p16 + 2 * i, (u8)path[i]);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_resolve(ns, p16, n, &e, nb), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_record(ns, &e, &rv), 0);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.table_id = rv.holder;
	t.emb = rv.val;
	t.emb_len = rv.len;
	w.simple = refs_attr_simple_keys(refs_le32(rv.val + 0x0C));
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, wl_cb, &w, &ti), 0);
	KUNIT_EXPECT_EQ(test, ti.root_level, level);
	KUNIT_EXPECT_EQ(test, w.n, rv.rec.reparse_tag ? 3 : 2);
	KUNIT_EXPECT_EQ(test, w.type[0], n38 ? 0x38 : 0x39);
	KUNIT_EXPECT_EQ(test, w.type[1], 0x90);
	if (!v14)
		KUNIT_EXPECT_EQ(test, rv.len, 640);
	if (level && !v14) {
		const u8 *r = rv.val;
		const u8 *row;

		/* F-WR-134 R-12, F-WR-138 */
		KUNIT_EXPECT_EQ(test, refs_le32(r + 0x0C),
				k == WL_34 ? 0x190 : 0x1D0);
		KUNIT_EXPECT_EQ(test, refs_le16(r + 0x14), 2);
		KUNIT_EXPECT_EQ(test, refs_le16(r + 0x16), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(r + 0x18), 1);
		KUNIT_EXPECT_EQ(test, refs_le64(r + 0x20), w.n);
		KUNIT_EXPECT_EQ(test, r[ih + REFS_IHDR_LEVEL_OFF], 1);
		KUNIT_EXPECT_EQ(test,
				refs_le32(r + ih + REFS_IHDR_ROW_COUNT_OFF), 1);
		row = r + ih + refs_le16(r + ih + refs_le32(r + ih +
						REFS_IHDR_KIDX_START_OFF));
		KUNIT_EXPECT_EQ(test, refs_le16(row + 6), 0);	/* key */
		KUNIT_EXPECT_EQ(test, refs_le16(row + 8), 2);	/* flags */
		KUNIT_EXPECT_EQ(test, refs_le16(row + 12), 48);	/* value */
	}
	refs_recval_free(&rv);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

/* names around the limits, and the most */
static const u16 wl_len[] = { 1, 50, 51, 52, 55, 56, 96, 97, 200, 254, 255 };

/* the longest name of a new folder's record with one level (F-WR-138) */
static const u16 wl_fit[] = { [WL_34] = 51, [WL_37] = 96, [WL_37U] = 55,
			      [WL_314] = 255 };

static const char *const wl_ver[] = { [WL_34] = "3.4", [WL_37] = "3.7",
				      [WL_37U] = "3.7u", [WL_314] = "3.14",
				      [WL_314U] = "3.14u" };

static void wl_base(struct kunit *test, enum wl_vol k, u32 cs,
		    struct refs_dev **out)
{
	if (k == WL_37U || k == WL_314U)
		wl_upgraded(test, k == WL_37U ? 7 : 14, cs, out);
	else
		KUNIT_ASSERT_EQ(test, wl_mkfs(wl_ver[k], cs, out), 0);
}

/* One folder through every length and back, @fit the longest that fits */
static void wl_walk(struct kunit *test, struct ws *s, enum wl_vol k,
		    const char *path, u32 fit)
{
	char from[300], to[300];
	bool leaf = false;
	u32 i;

	snprintf(from, sizeof(from), "%s", path);
	for (i = 0; i < ARRAY_SIZE(wl_len); i++) {
		wl_name(to, "/o/", 'w', wl_len[i]);
		if (i)
			KUNIT_ASSERT_EQ(test, wl_do(s, WS_RENAME, from, to, 0), 0);
		else
			KUNIT_ASSERT_EQ(test, wl_do(s, WS_RENAME, from, "/o/wx", 0), 0);
		leaf |= wl_len[i] > fit;
		snprintf(from, sizeof(from), "%s", i ? to : "/o/wx");
		wl_commit(test, s, to);
		wl_form(test, s, from + 1, k, leaf);
	}
	/* the leaf stays with a short name: valid, F-WR-138 */
	KUNIT_ASSERT_EQ(test, wl_do(s, WS_RENAME, from, "/o/w", 0), 0);
	wl_commit(test, s, "back");
	wl_form(test, s, "o/w", k, leaf);
	KUNIT_ASSERT_EQ(test, wl_do(s, WS_RMDIR, "/o/w", NULL, 0), 0);
	wl_commit(test, s, "walked");
}

static void wl_story(struct kunit *test, enum wl_vol k, u32 cs, bool cuts)
{
	const bool two = k != WL_314;
	char up[300];
	char msg[256], a[1024], b[1024], c[1400];
	struct refs_dev *base = NULL;
	struct ws s = {};
	u32 i;

	wl_base(test, k, cs, &base);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/t", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/o", NULL, 0), 0);
	/* mkdir, and a file in each in the same transaction */
	for (i = 0; i < ARRAY_SIZE(wl_len); i++) {
		wl_name(a, "/t/", 'a', wl_len[i]);
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, a, NULL, 0), 0);
		snprintf(b, sizeof(b), "%s/f", a);
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_CREATE, b, NULL, 3000), 0);
	}
	wl_commit(test, &s, "mkdir");
	for (i = 0; i < ARRAY_SIZE(wl_len); i++)
		wl_form(test, &s, wl_name(a, "t/", 'a', wl_len[i]), k,
			wl_len[i] > wl_fit[k]);
	/* rename: short to long, long to long, and long to short */
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t/a",
				    wl_name(b, "/t/", 'b', 255), 0), 0);
	wl_commit(test, &s, "short to long");
	wl_form(test, &s, b + 1, k, two);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, b,
				    wl_name(c, "/t/", 'c', 140), 0), 0);
	wl_commit(test, &s, "long to long");
	wl_form(test, &s, c + 1, k, two);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, c, "/t/c", 0), 0);
	wl_commit(test, &s, "long to short");
	wl_form(test, &s, "t/c", k, two);
	/* a second rename in one transaction goes over a commit */
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t/c", c, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, c, b, 0), 0);
	wl_commit(test, &s, "twice");
	wl_form(test, &s, b + 1, k, two);
	/* move, with a file in it, then use it */
	wl_name(c, "/o/", 'b', 255);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, b, c, 0), 0);
	wl_commit(test, &s, "move");
	wl_form(test, &s, c + 1, k, two);
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_SETTIME, c, NULL, ~0ULL), 0);
	snprintf(a, sizeof(a), "%s/g", c);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_CREATE, a, NULL, 70000), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_DELETE, a, NULL, 0), 0);
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_RMDIR, c, NULL, 0), -ENOTEMPTY);
	snprintf(a, sizeof(a), "%s/f", c);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_DELETE, a, NULL, 0), 0);
	wl_commit(test, &s, "use");
	/* and gone, its leaf page too (the checker finds a leaked cluster) */
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, c, NULL, 0), 0);
	/* made and gone in one transaction */
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, c, NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, c, NULL, 0), 0);
	wl_commit(test, &s, "rmdir");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/o/new", NULL, 0), 0);
	wl_walk(test, &s, k, "/o/new", wl_fit[k]);
	/* a folder of 3.4 keeps its longer 0x90 row: 51 as there (H) */
	if (k == WL_37U) {
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/34", "/o/34", 0), 0);
		wl_walk(test, &s, k, "/o/34", wl_fit[WL_34]);
		wl_name(up, "/", 'y', 200);
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, up, "/y", 0), 0);
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/y", "/o/y", 0), 0);
		wl_commit(test, &s, "a leaf of 3.4");
		wl_form(test, &s, "o/y", k, 1);
		/* a move with a new name (spec 060): its 0x38 row in the leaf */
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/o/y", up, 0), 0);
		wl_commit(test, &s, "a leaf of 3.4, one step");
		wl_form(test, &s, up + 1, k, 1);
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, up, "/o/y", 0), 0);
		wl_walk(test, &s, k, "/o/y", 0);
	}
	if (cuts)
		wl_cuts(test, &s, base, "cut");
	ws_free(&s);
	refs_dev_put(base);
}

/* A reparse point on a folder with a leaf, and a leaf for a reparse point */
static void wl_reparse(struct kunit *test, enum wl_vol k, u32 cs)
{
	const bool two = k != WL_314;
	char msg[256], a[300], b[300];
	struct refs_dev *base = NULL;
	struct ws s = {};

	wl_base(test, k, cs, &base);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/t", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/t/j", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPSET, "/t/j", NULL, 160), 0);
	wl_commit(test, &s, "reparse");
	wl_form(test, &s, "t/j", k, two);
	wl_name(a, "/t/", 'j', 200);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t/j", a, 0), 0);
	wl_commit(test, &s, "reparse, long");
	wl_name(b, "/", 'j', 200);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, a, b, 0), 0);
	wl_commit(test, &s, "reparse, move");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, b, NULL, 0), 0);
	/* the name first: set, changed to both sides, taken away, set again */
	wl_name(a, "/t/", 'k', 255);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, a, NULL, 0), 0);
	wl_commit(test, &s, "long");
	wl_form(test, &s, a + 1, k, two);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPSET, a, NULL, 90), 0);
	wl_commit(test, &s, "long, reparse");
	wl_form(test, &s, a + 1, k, two);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPSET, a, NULL, 1500), 0);
	wl_commit(test, &s, "long, larger");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPSET, a, NULL, 10), 0);
	wl_commit(test, &s, "long, smaller");
	wl_form(test, &s, a + 1, k, two);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPDEL, a, NULL, 0), 0);
	wl_commit(test, &s, "long, none");
	wl_form(test, &s, a + 1, k, two);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPSET, a, NULL, 40), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, a, "/t/k", 0), 0);
	wl_commit(test, &s, "reparse, short");
	wl_form(test, &s, "t/k", k, two);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, "/t/k", NULL, 0), 0);
	wl_commit(test, &s, "reparse, rmdir");
	wl_cuts(test, &s, base, "reparse, cut");
	ws_free(&s);
	refs_dev_put(base);
}

/* The folder @path of a 3.14 volume gets a leaf, as an upgraded junction */
static void wl_leaf(struct kunit *test, struct ws *s, const char *path)
{
	wl_commit(test, s, "before the leaf");
	KUNIT_ASSERT_EQ(test, ws_dir_leaf(s, path), 0);
	wl_commit(test, s, "leaf");
	wl_form(test, s, path + 1, WL_314, 1);
}

/*
 * 3.14: a record over a leaf (F-WR-138). A rename and a move take the rows
 * back (F-WR-129), times and names in the folder leave them, the reparse
 * point of such a folder is refused as before, rmdir frees the leaf.
 */
static void wl_314_leaf(struct kunit *test, u32 cs)
{
	char msg[256], a[300];
	struct refs_dev *base = NULL;
	struct ws s = {};
	u32 n;

	wl_base(test, WL_314, cs, &base);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/t", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/o", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/t/j", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPSET, "/t/j", NULL, 90), 0);
	wl_leaf(test, &s, "/t/j");
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_SETTIME, "/t/j", NULL, ~0ULL), 0);
	wl_commit(test, &s, "times");
	wl_form(test, &s, "t/j", WL_314, 1);
	n = refs_wdev_nevents(s.rec);
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_RPSET, "/t/j", NULL, 40), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_RPDEL, "/t/j", NULL, 0), -EOPNOTSUPP);
	KUNIT_EXPECT_FALSE(test, s.w.changed);
	KUNIT_EXPECT_EQ(test, refs_wdev_nevents(s.rec), n);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t/j", "/t/k", 0), 0);
	wl_commit(test, &s, "rename");
	wl_form(test, &s, "t/k", WL_314, 0);
	wl_leaf(test, &s, "/t/k");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t/k", "/o/k", 0), 0);
	wl_commit(test, &s, "move");
	wl_form(test, &s, "o/k", WL_314, 0);
	wl_leaf(test, &s, "/o/k");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/o/k", "/t/kk", 0), 0);
	wl_commit(test, &s, "move and rename");
	wl_form(test, &s, "t/kk", WL_314, 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t/kk", "/o/k", 0), 0);
	wl_leaf(test, &s, "/o/k");
	wl_name(a, "/o/", 'k', 255);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/o/k", a, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, a, "/o/m", 0), 0);
	wl_commit(test, &s, "long and back");
	wl_leaf(test, &s, "/o/m");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, "/o/m", NULL, 0), 0);
	wl_commit(test, &s, "rmdir");
	/* a plain folder with names in it */
	wl_leaf(test, &s, "/t");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_CREATE, "/t/f", NULL, 5000), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/t/d", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t/f", "/t/g", 0), 0);
	wl_commit(test, &s, "names");
	wl_form(test, &s, "t", WL_314, 1);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, "/t", "/o/t", 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_DELETE, "/o/t/g", NULL, 0), 0);
	wl_commit(test, &s, "moved with names");
	wl_form(test, &s, "o/t", WL_314, 0);
	wl_cuts(test, &s, base, "leaf, cut");
	ws_free(&s);
	refs_dev_put(base);
}

/*
 * A folder with a leaf for its long name on 3.4, now on 3.14; renamed and
 * then moved, or both in @one step (spec 060)
 */
static void wl_314_from34(struct kunit *test, u32 cs, bool one)
{
	char msg[256], y[300], z[300];
	struct refs_dev *base = NULL;
	struct ws s = {};

	wl_base(test, WL_314U, cs, &base);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	wl_name(y, "/", 'y', 200);
	wl_form(test, &s, y + 1, WL_314U, 1);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_CREATE, "/34/f", NULL, 5000), 0);
	wl_name(z, one ? "/34/" : "/", 'z', 255);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, y, z, 0), 0);
	wl_name(y, "/34/", 'z', 255);
	if (!one)
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, z, y, 0), 0);
	wl_commit(test, &s, "a leaf of 3.4, on 3.14");
	wl_form(test, &s, y + 1, WL_314U, 0);
	if (!one)
		KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, y, "/34/z", 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RENAME, one ? y : "/34/z", "/z", 0), 0);
	wl_commit(test, &s, "short again");
	wl_form(test, &s, "z", WL_314U, 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, "/z", NULL, 0), 0);
	wl_commit(test, &s, "rmdir");
	wl_cuts(test, &s, base, "from 3.4, cut");
	ws_free(&s);
	refs_dev_put(base);
}

/*
 * rmdir as the first change: the folder's record is converted, and the
 * operation asks for a commit of only that (refs_wsess_again()). Then the
 * other folder: the upgrade gives the row of table 0x21 the number of pages
 * in it (F-WR-016), or the free of the third page of 3.4 finds none counted
 */
static void wl_rmdir_first(struct kunit *test, enum wl_vol k, bool lng)
{
	char msg[256], y[300] = "/34", other[300] = "/34";
	struct refs_dev *base = NULL;
	struct ws s = {};

	wl_base(test, k, 4096, &base);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	wl_name(lng ? y : other, "/", 'y', 200);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, y, NULL, 0), 0);
	wl_commit(test, &s, "rmdir first");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, other, NULL, 0), 0);
	wl_commit(test, &s, "rmdir of the other");
	wl_cuts(test, &s, base, "rmdir first, cut");
	ws_free(&s);
	refs_dev_put(base);
}

/* A name in a folder with a leaf from 3.4 converts it and nothing else */
static void wl_name_first(struct kunit *test)
{
	char msg[256], y[300], f[304];
	struct refs_dev *base = NULL;
	struct ws s = {};

	wl_base(test, WL_37U, 4096, &base);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	wl_name(y, "/", 'y', 200);
	snprintf(f, sizeof(f), "%s/f", y);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_CREATE, f, NULL, 5000), 0);
	wl_commit(test, &s, "a name first");
	wl_form(test, &s, y + 1, WL_37U, 1);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_DELETE, f, NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RPSET, y, NULL, 90), 0);
	wl_commit(test, &s, "a reparse point");
	wl_form(test, &s, y + 1, WL_37U, 1);
	wl_cuts(test, &s, base, "a name first, cut");
	ws_free(&s);
	refs_dev_put(base);
}

static void wlong_34(struct kunit *test)
{
	wl_story(test, WL_34, 4096, true);
	wl_story(test, WL_34, 65536, true);
	wl_reparse(test, WL_34, 4096);
}

static void wlong_37(struct kunit *test)
{
	wl_story(test, WL_37, 4096, true);
	wl_story(test, WL_37, 65536, true);
	wl_reparse(test, WL_37, 4096);
	wl_reparse(test, WL_37, 65536);
}

/* with the 0x38 row of 3.4 (F-WR-125); the lengths are H (F-WR-138) */
static void wlong_37_upgraded(struct kunit *test)
{
	wl_story(test, WL_37U, 4096, true);
	wl_story(test, WL_37U, 65536, false);
	wl_reparse(test, WL_37U, 4096);
}

static void wlong_314(struct kunit *test)
{
	wl_story(test, WL_314, 4096, true);
	wl_story(test, WL_314, 65536, false);
	wl_reparse(test, WL_314, 4096);
}

static void wlong_314_leaf(struct kunit *test)
{
	wl_314_leaf(test, 4096);
	wl_314_leaf(test, 65536);
	wl_314_from34(test, 4096, false);
	wl_314_from34(test, 4096, true);
}

static void wlong_upgraded_first(struct kunit *test)
{
	u32 i;

	for (i = 0; i < 4; i++)
		wl_rmdir_first(test, i < 2 ? WL_37U : WL_314U, i % 2);
	wl_name_first(test);
}

/* The rows of table 0x21 the writer counts again; @first the first one */
static u32 wl_wrong(struct kunit *test, struct ws *s, struct refs_ancrow *first)
{
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_volume *vol = NULL;
	struct refs_dev *dev = NULL;
	u32 n = 0;

	memset(first, 0xFF, sizeof(*first));
	KUNIT_EXPECT_EQ(test, ws_view_create(s->ov, &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	if (al && vol && !refs_alloc_open(vol, NULL, al)) {
		n = al->nc.n;
		if (n)
			*first = al->nc.r[0];
		KUNIT_EXPECT_FALSE(test, al->nc.failed);
		refs_alloc_release(al);
	} else {
		KUNIT_EXPECT_TRUE(test, false);	/* it does not open */
	}
	refs_volume_close(vol);
	refs_dev_put(dev);
	free(al);
	return n;
}

/*
 * A volume an older refs-upgrade wrote: its counts of metadata clusters are
 * below what is there. The first commit writes the right ones, the
 * folders removed later free no more than that, and every state on the way
 * is good
 */
static void wl_old_counts(struct kunit *test, enum wl_vol k, u32 cs)
{
	struct refs_ancrow w, w2;
	struct refs_dev *base = NULL;
	char msg[256], y[300];
	struct ws s = {};

	refs_alloc_test_upg_clock = true;
	wl_base(test, k, cs, &base);
	refs_alloc_test_upg_clock = false;
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	KUNIT_EXPECT_GT(test, wl_wrong(test, &s, &w), 0);
	KUNIT_EXPECT_EQ(test, w.start, 0);
	KUNIT_EXPECT_GT(test, w.nc, w.disk);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, "/34", NULL, 0), 0);
	wl_commit(test, &s, "old counts, rmdir");
	KUNIT_EXPECT_EQ(test, wl_wrong(test, &s, &w2), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_RMDIR, wl_name(y, "/", 'y', 200),
				    NULL, 0), 0);
	wl_commit(test, &s, "old counts, rmdir of the other");
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_MKDIR, "/new", NULL, 0), 0);
	KUNIT_ASSERT_EQ(test, wl_do(&s, WS_CREATE, "/new/f", NULL, 90000), 0);
	wl_commit(test, &s, "old counts, new ones");
	KUNIT_EXPECT_EQ(test, wl_wrong(test, &s, &w2), 0);
	wl_cuts(test, &s, base, "old counts, cut");
	ws_free(&s);
	refs_dev_put(base);
}

/*
 * The same volume with a page that cannot be read: the counts cannot be made
 * again, the allocator says so and the writer does not start
 */
static void wlong_old_counts_lost(struct kunit *test)
{
	struct refs_dev *base = NULL, *ov = NULL, *dev;
	struct refs_volume *vol;
	struct refs_alloc *al = calloc(1, sizeof(*al));
	u8 pg[4096], bad[16];
	bool found = false;
	char msg[256];
	struct ws s = {};
	u64 at;

	refs_alloc_test_upg_clock = true;
	wl_base(test, WL_37U, 4096, &base);
	refs_alloc_test_upg_clock = false;
	KUNIT_ASSERT_TRUE(test, al);
	KUNIT_ASSERT_EQ(test, ws_ov_create(base, &ov), 0);
	memset(bad, 0xAA, sizeof(bad));
	for (at = 0; !found && at < (64U << 20); at += sizeof(pg)) {
		KUNIT_ASSERT_EQ(test, refs_dev_read(ov, at, pg, sizeof(pg)), 0);
		if (memcmp(pg, "MSB+", 4))
			continue;
		KUNIT_ASSERT_EQ(test, refs_dev_write(ov, at + 0x800, bad,
						     sizeof(bad)), 0);
		dev = NULL;
		vol = NULL;
		KUNIT_ASSERT_EQ(test, ws_view_create(ov, &dev), 0);
		if (!refs_volume_open(dev, NULL, &vol) &&
		    !refs_alloc_open(vol, NULL, al)) {
			found = al->nc.failed;
			KUNIT_EXPECT_TRUE(test, !found || !al->nc.n);
			refs_alloc_release(al);
		}
		refs_volume_close(vol);
		refs_dev_put(dev);
		if (!found)
			KUNIT_ASSERT_EQ(test, refs_dev_write(ov, at + 0x800,
							     pg + 0x800,
							     sizeof(bad)), 0);
	}
	KUNIT_EXPECT_TRUE(test, found);
	KUNIT_EXPECT_NE(test, ws_start(&s, ov, 0, msg, sizeof(msg)), 0);
	ws_free(&s);
	free(al);
	refs_dev_put(ov);
	refs_dev_put(base);
}

static void wlong_old_counts(struct kunit *test)
{
	wl_old_counts(test, WL_37U, 4096);
	wl_old_counts(test, WL_314U, 4096);
	wl_old_counts(test, WL_37U, 65536);
}

static int wl_row(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

/*
 * The state on @dev: the strict checker, and with @size the table of "/f":
 * more than 138 rows, below a root of level 1. The file is not read whole
 * (7 GiB of zeros): its last bytes.
 */
static void wl_runs_good(struct kunit *test, struct refs_dev *dev, u64 size,
			 u32 cut)
{
	static const u8 name[] = { '/', 0, 'f', 0 };
	struct refs_strict_report rep = {};
	struct refs_stream_info si;
	struct refs_tree_info ti = {};
	struct refs_volume *vol = NULL;
	struct refs_stream *st = NULL;
	struct refs_ns *ns = NULL;
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[1024], tail[16];
	u32 n = 0, done = 0;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	KUNIT_EXPECT_EQ(test, refs_strict_run(vol, &rep), 0);
	KUNIT_EXPECT_EQ_MSG(test, rep.errors, 0, "cut %u: %s", cut,
			    rep.n ? rep.f[0].text : "");
	refs_strict_free(&rep);
	if (size) {
		KUNIT_ASSERT_EQ(test, refs_ns_resolve(ns, name, 2, &e, nb), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_record(ns, &e, &rv), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(vol, &rv, REFS_S_DATA,
							   NULL, 0, &st), 0);
		refs_stream_stat(st, &si);
		KUNIT_EXPECT_EQ(test, si.size, size);
		KUNIT_EXPECT_EQ(test, refs_stream_rows_info(st, wl_row, &n, &ti),
				0);
		KUNIT_EXPECT_GT(test, n, 138);
		KUNIT_EXPECT_EQ(test, ti.root_level, 1);
		KUNIT_EXPECT_EQ(test, refs_stream_read(st, size - sizeof(tail),
						       tail, sizeof(tail), &done),
				0);
		KUNIT_EXPECT_EQ(test, done, sizeof(tail));
		refs_stream_close(st);
		refs_recval_free(&rv);
	}
	refs_ns_close(ns);
	refs_volume_close(vol);
}

/*
 * A new file (3.14: resident data) whose first change is a SetLength to
 * @mib MiB on a sparse 50 GiB volume: more runs than one level of the stream
 * table holds (138 at 4 KiB, F-WR-118), so the table gets pages at once, as
 * the table of a file that grows there does. The writer goes on after it, and
 * a cut after every write leaves a good volume.
 */
static void wl_first_runs(struct kunit *test, const char *ver, u32 cs,
			  bool integ, u64 mib)
{
	const u64 size = mib << 20;
	struct refs_dev *base = NULL, *v = NULL;
	char path[4096], msg[256];
	struct ws s = {};
	u32 n, i, *pts;

	KUNIT_ASSERT_EQ(test, wl_mkfs_size(ver, cs, "53687091200", path,
					   sizeof(path)), 0);
	KUNIT_EXPECT_EQ(test, refs_filedev_open(path, &base), 0);
	unlink(path);
	KUNIT_ASSERT_NOT_NULL(test, base);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	/* the switch takes empty resident data only */
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_CREATE, "/f", NULL, integ ? 0 : 100),
			0);
	if (integ)
		KUNIT_EXPECT_EQ(test, wl_do(&s, WS_INTEG, "/f", NULL, 1), 0);
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_TRUNC, "/f", NULL, size), 0);
	KUNIT_ASSERT_FALSE(test, s.w.poisoned);
	/* the next change, before and after a commit, goes on with that table */
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_APPEND, "/f", NULL, 5000), 0);
	KUNIT_EXPECT_EQ(test, ws_commit(&s), 0);
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_APPEND, "/f", NULL, 5000), 0);
	KUNIT_EXPECT_EQ(test, wl_do(&s, WS_CREATE, "/g", NULL, 5000), 0);
	KUNIT_EXPECT_EQ(test, ws_commit(&s), 0);
	KUNIT_ASSERT_EQ(test, ws_view_create(s.ov, &v), 0);
	wl_runs_good(test, v, size + 10000, 0);
	refs_dev_put(v);
	n = refs_wdev_nevents(s.rec) + 1;
	pts = calloc(n, sizeof(*pts));
	KUNIT_ASSERT_NOT_NULL(test, pts);
	n = ws_points(s.rec, n, 1, pts);
	KUNIT_EXPECT_GT(test, n, 10);
	for (i = 0; i < n; i++) {
		KUNIT_ASSERT_EQ(test, ws_cut(s.rec, base, pts[i], 1,
					     WS_LOSS_NONE, 512, &v), 0);
		wl_runs_good(test, v, 0, pts[i]);
		refs_dev_put(v);
	}
	free(pts);
	ws_free(&s);
	refs_dev_put(base);
}

static void wlong_first_runs(struct kunit *test)
{
	wl_first_runs(test, "3.14", 4096, false, 7000);
	wl_first_runs(test, "3.14", 4096, true, 7000);
	wl_first_runs(test, "3.14", 65536, false, 9000);
	wl_first_runs(test, "3.7", 4096, false, 7000);
}

static struct kunit_case refs_wlong_steps_cases[] = {
	KUNIT_CASE(wlong_34),
	KUNIT_CASE(wlong_37),
	KUNIT_CASE(wlong_37_upgraded),
	KUNIT_CASE(wlong_314),
	KUNIT_CASE(wlong_314_leaf),
	KUNIT_CASE(wlong_upgraded_first),
	KUNIT_CASE(wlong_old_counts),
	KUNIT_CASE(wlong_old_counts_lost),
	KUNIT_CASE(wlong_first_runs),
	{}
};

static struct kunit_suite refs_wlong_steps_suite = {
	.name = "refs_wlong_steps",
	.test_cases = refs_wlong_steps_cases,
};

kunit_test_suite(refs_wlong_steps_suite);
