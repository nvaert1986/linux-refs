// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wea_steps_test.c - writing EAs through the writer session (spec 050
 * T008, T009, T011): on fresh mkfs.refs volumes the first EA on a file
 * and on a folder with children, changes, removes, the last remove, the
 * refusals of the interface and of 3.4 and 3.7 (nothing written), lists
 * padded to 8 (Windows' form) and unpadded (F-FEAT-054), files with hard
 * links and files that move (F-FEAT-080: the sizes in every reference row);
 * after each commit the strict checker without
 * error, the reader's list, attribute 0x40000, +0x50 and the folder's
 * reference row +0x48, +0x4A (F-REC-020, F-NS-017). Other operations on an entry
 * with EAs keep its 0xD0 and 0xE0 rows byte for byte (FR-003), on our own
 * EAs and on Windows' EA images (REFS_EA_DIR; skipped without it).
 * Invented names and values only. Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_ea.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wea.h"
#include "tests/refs_wstep.h"

/* A fresh mkfs.refs volume of 3.@minor at cluster size @cs */
static int es_mkfs(const char *ver, u32 cs, struct refs_dev **out)
{
	const char *tmp = getenv("TMPDIR");
	char path[4096], err[512], csz[16];
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	const char *const argv[] = { "mkfs.refs", "-q", "-V", ver, "-c", csz,
				     "--size", "1207959552", path, NULL };
	int fd, ret;

	snprintf(csz, sizeof(csz), "%u", cs);
	snprintf(path, sizeof(path), "%s/wea-steps-XXXXXX", tmp ? tmp : "/tmp");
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
	if (!ret)
		ret = refs_filedev_open(path, out);
	unlink(path);
	return ret;
}

/* One operation of the flat form's fields */
static int es_do(struct ws *s, enum ws_kind k, const char *path,
		 const char *name, u64 a, u64 c)
{
	struct ws_op op = { .kind = k, .path = path, .stream = name, .a = a,
			    .c = c, .seed = "50", .via = -1 };

	if (k == WS_WRITE)
		op.b = 64;
	if (k == WS_RENAME || k == WS_LINK) {
		op.dst = name;
		op.stream = NULL;
		op.a = 0;
	}
	return ws_do(s, &op);
}

/* A read-only view of the session's image with its namespace */
struct es_view {
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
};

static int es_open(struct ws *s, struct es_view *v)
{
	int ret;

	memset(v, 0, sizeof(*v));
	ret = ws_view_create(s->ov, &v->dev);
	if (!ret)
		ret = refs_volume_open(v->dev, NULL, &v->vol);
	if (!ret)
		ret = refs_ns_open(v->vol, &v->ns);
	return ret;
}

static void es_close(struct es_view *v)
{
	refs_ns_close(v->ns);
	refs_volume_close(v->vol);
	refs_dev_put(v->dev);
}

static int es_resolve(struct es_view *v, const char *path,
		      struct refs_entry *e, u8 *nb)
{
	u8 p16[512];
	u16 i, n = strlen(path);

	for (i = 0; i < n; i++)
		refs_put_le16(p16 + 2 * i, (u8)path[i]);
	return refs_ns_resolve(v->ns, p16, n, e, nb);
}

/* The EA rows of an entry as one blob (key, value, flags of each) */
struct es_blob {
	u8 b[200000];
	u32 n;
	u32 rows;
};

static int blob_cb(void *ctx, const struct refs_row *row)
{
	struct es_blob *bl = ctx;
	const u8 *lk = row->key + 8;
	u16 t;

	if (row->key_len < 14 || refs_le16(lk + 2) != 0x8000)
		return 0;
	t = refs_le16(lk + 4);
	if (t != 0xD0 && t != 0xE0)
		return 0;
	if (bl->n + row->key_len + row->val_len + 2 > sizeof(bl->b))
		return -E2BIG;
	memcpy(bl->b + bl->n, row->key, row->key_len);
	bl->n += row->key_len;
	memcpy(bl->b + bl->n, row->val, row->val_len);
	bl->n += row->val_len;
	refs_put_le16(bl->b + bl->n, row->flags);
	bl->n += 2;
	bl->rows++;
	return 0;
}

/* The blob, the attribute and +0x50 of @path in the session's image */
static int es_rows(struct ws *s, const char *path, struct es_blob *bl,
		   u32 *attr, u32 *si50)
{
	struct refs_tree t = {};
	struct refs_recval rv;
	struct refs_entry e;
	struct es_view v;
	u8 nb[1024];
	int ret = es_open(s, &v);

	bl->n = 0;
	bl->rows = 0;
	if (!ret)
		ret = es_resolve(&v, path, &e, nb);
	if (!ret)
		ret = refs_ns_record(v.ns, &e, &rv);
	if (!ret) {
		t.pc = &v.vol->pc;
		t.cmap = &v.vol->cmap;
		t.table_id = rv.holder;
		t.emb = rv.val;
		t.emb_len = rv.len;
		ret = refs_tree_iter(&t, blob_cb, bl, NULL);
		if (ret > 0)
			ret = 0;
		*attr = refs_le32(rv.val + 0x28 + 0x20);
		*si50 = refs_le32(rv.val + 0x28 + 0x50);
		refs_recval_free(&rv);
	}
	es_close(&v);
	return ret;
}

/* The reader's EAs of @path: count, and the packed size */
static int es_eas(struct ws *s, const char *path, struct refs_ea_set *set)
{
	struct refs_entry e;
	struct es_view v;
	u8 nb[1024];
	int ret = es_open(s, &v);

	if (!ret)
		ret = es_resolve(&v, path, &e, nb);
	if (!ret)
		ret = refs_ea_read(v.ns, &e, set);
	es_close(&v);
	return ret;
}

struct ref_find {
	const char *name;
	int ea;
	int pad;
	u64 rest;
};

static int ref_cb(void *ctx, const struct refs_row *row)
{
	struct ref_find *f = ctx;
	u16 i, n = strlen(f->name);

	if (row->key_len != 4 + 2 * n || refs_le16(row->key) != 0x30 ||
	    refs_le16(row->key + 2) != 2 || row->val_len < 0x54)
		return 0;
	for (i = 0; i < n; i++)
		if (refs_le16(row->key + 4 + 2 * i) != (u8)f->name[i])
			return 0;
	f->ea = refs_le16(row->val + 0x48);
	f->pad = refs_le16(row->val + 0x4A);
	f->rest = refs_le64(row->val + 0x4C);
	return 0;
}

/* The EA bytes of @name's reference row in folder @dir, NULL for the root */
static struct ref_find es_ref(struct ws *s, const char *dir, const char *name)
{
	struct ref_find f = { .name = name, .ea = -1 };
	struct refs_tree t = {};
	struct refs_object o;
	struct refs_entry e;
	struct es_view v;
	u64 id = REFS_NS_ROOT;
	u8 nb[1024];

	if (es_open(s, &v))
		return f;
	if (dir)
		id = es_resolve(&v, dir, &e, nb) ? 0 : e.dir_id;
	if (!refs_obj_lookup(v.vol, id, &o)) {
		t.pc = &v.vol->pc;
		t.cmap = &v.vol->cmap;
		t.root = &o.root;
		t.table_id = id;
		refs_tree_iter(&t, ref_cb, &f, NULL);
	}
	es_close(&v);
	return f;
}

/* +0x48 of folder @name's reference row in the root (F-NS-017) */
static int es_ref48(struct ws *s, const char *name)
{
	return es_ref(s, NULL, name).ea;
}

/*
 * The reference row of @name in @dir has the EA sizes of its own EAs, counted
 * here entry by entry (F-FEAT-080); returns how many EAs
 */
static u32 es_sizes(struct kunit *test, struct ws *s, const char *dir,
		    const char *name)
{
	struct ref_find f = es_ref(s, dir, name);
	u32 i, packed = 0, full = 0, n;
	struct refs_ea_set set;
	char path[300];

	snprintf(path, sizeof(path), "%s%s%s", dir ? dir : "", dir ? "/" : "",
		 name);
	KUNIT_EXPECT_EQ(test, es_eas(s, path, &set), 0);
	for (i = 0; i < set.n; i++) {
		u32 len = 8 + set.e[i].name_len + 1 + set.e[i].val_len;

		packed += len - 4;
		full += (len + 3) & ~3u;
	}
	n = set.n;
	KUNIT_EXPECT_EQ_MSG(test, f.ea, (int)packed, "%s", path);
	KUNIT_EXPECT_EQ_MSG(test, f.pad, (int)(full - packed), "%s", path);
	KUNIT_EXPECT_EQ(test, f.rest, 0);
	refs_ea_free(&set);
	return n;
}

static void es_strict(struct kunit *test, struct ws *s)
{
	struct refs_dev *v = NULL;
	struct ws_check c;

	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &v), 0);
	ws_check_dev(v, NULL, true, &c);
	refs_dev_put(v);
	KUNIT_EXPECT_TRUE(test, c.opened);
	KUNIT_EXPECT_EQ(test, c.errors, 0);
	KUNIT_EXPECT_EQ(test, c.read_errors, 0);
	if (c.errors || c.read_errors)
		printf("# wea steps: %s\n", c.first);
}

static const char *const ea_names[] = { "USER.LOWER", "ZETA" };

/* The story of FR-004 to FR-015 on a fresh 3.14 volume */
static void steps_314(struct kunit *test, u32 cs)
{
	struct refs_dev *base = NULL;
	struct es_blob *b1, *b2;
	struct refs_ea_set set;
	struct ws s = {};
	char msg[256], longname[260];
	u32 attr, si50, i;

	refs_wea_pad = 8;
	KUNIT_ASSERT_EQ(test, es_mkfs("3.14", cs, &base), 0);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	b1 = calloc(1, sizeof(*b1));
	b2 = calloc(1, sizeof(*b2));
	KUNIT_ASSERT_TRUE(test, b1 && b2);
	KUNIT_ASSERT_EQ(test, es_do(&s, WS_MKDIR, "/d", NULL, 0, 0), 0);
	KUNIT_ASSERT_EQ(test, es_do(&s, WS_CREATE, "/d/f", NULL, 3000, 0), 0);
	KUNIT_ASSERT_EQ(test, es_do(&s, WS_CREATE, "/d/g", NULL, 10, 0), 0);
	/* first EA on a file, a change, a second EA, the folder's first */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/f", "user.Lower", 5, 0),
			0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/f", "USER.LOWER", 7, 0),
			0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/f", "Zeta", 300, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d", "folder.ea", 8, 0), 0);
	/* the interface's refusals, nothing changed */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/f", "user.lower", 3,
				    REFS_WEA_CREATE), -EEXIST);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/f", "none", 3,
				    REFS_WEA_REPLACE), -ENODATA);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EADEL, "/d/f", "none", 0, 0),
			-ENODATA);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/f", "bad\tname", 3, 0),
			-EINVAL);
	memset(longname, 'n', 255);
	longname[255] = 0;
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/f", longname, 3, 0),
			-ERANGE);
	longname[254] = 0;
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/g", longname, 3, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/d/g", "huge", 70000, 0),
			-E2BIG);
	KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
	es_strict(test, &s);

	KUNIT_ASSERT_EQ(test, es_eas(&s, "d/f", &set), 0);
	KUNIT_EXPECT_EQ(test, set.n, 2);
	for (i = 0; i < set.n && i < 2; i++)
		KUNIT_EXPECT_EQ(test, memcmp(set.e[i].name, ea_names[i],
					     set.e[i].name_len), 0);
	KUNIT_EXPECT_EQ(test, set.e[0].val_len, 7);
	KUNIT_EXPECT_EQ(test, set.e[1].val_len, 300);
	KUNIT_ASSERT_EQ(test, es_rows(&s, "d/f", b1, &attr, &si50), 0);
	KUNIT_EXPECT_TRUE(test, attr & 0x40000);
	KUNIT_EXPECT_EQ(test, si50, set.packed);
	KUNIT_EXPECT_EQ(test, b1->rows, 2);
	refs_ea_free(&set);
	KUNIT_ASSERT_EQ(test, es_eas(&s, "d", &set), 0);
	KUNIT_EXPECT_EQ(test, set.n, 1);
	KUNIT_EXPECT_EQ(test, es_ref48(&s, "d"), set.packed);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, NULL, "d"), 1);
	refs_ea_free(&set);

	/* FR-003: other operations keep the rows byte for byte */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_WRITE, "/d/f", NULL, 100, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_APPEND, "/d/f", NULL, 9000, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_TRUNC, "/d/f", NULL, 2000, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_XSET, "/d/f", "side", 64, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_ATTRIB, "/d/f", NULL, 0x20, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/d/f", "/d/f2", 0, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/d", "/e", 0, 0), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
	es_strict(test, &s);
	KUNIT_ASSERT_EQ(test, es_rows(&s, "e/f2", b2, &attr, &si50), 0);
	KUNIT_EXPECT_EQ(test, b1->n, b2->n);
	KUNIT_EXPECT_EQ(test, memcmp(b1->b, b2->b, b1->n), 0);
	KUNIT_ASSERT_EQ(test, es_eas(&s, "e", &set), 0);
	KUNIT_EXPECT_EQ(test, es_ref48(&s, "e"), set.packed);
	refs_ea_free(&set);
	/*
	 * the first link of a file with EAs and its move to another folder
	 * make reference rows with both sizes, and keep the EAs' rows
	 */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_LINK, "/e/f2", "/e/l", 0, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/e/g", "/g", 0, 0), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
	es_strict(test, &s);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "f2"), 2);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "l"), 2);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, NULL, "g"), 1);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, NULL, "e"), 1);
	KUNIT_ASSERT_EQ(test, es_rows(&s, "e/l", b2, &attr, &si50), 0);
	KUNIT_EXPECT_EQ(test, b1->n, b2->n);
	KUNIT_EXPECT_EQ(test, memcmp(b1->b, b2->b, b1->n), 0);

	/* the unpadded form (F-FEAT-054: Windows accepts it), then padded */
	refs_wea_pad = 1;
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/e/f2", "more", 3, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EADEL, "/e", "FOLDER.EA", 0, 0), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
	es_strict(test, &s);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "f2"), 3);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "l"), 3);
	refs_wea_pad = 8;
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EADEL, "/e/f2", "more", 0, 0), 0);
	/* removes, an empty value too, the last one */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EADEL, "/e/f2", "zeta", 0, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/e/f2", "user.lower", 0, 0),
			0);
	KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
	es_strict(test, &s);
	KUNIT_ASSERT_EQ(test, es_rows(&s, "e/f2", b2, &attr, &si50), 0);
	KUNIT_EXPECT_EQ(test, b2->rows, 0);
	KUNIT_EXPECT_FALSE(test, attr & 0x40000);
	KUNIT_EXPECT_EQ(test, si50, 0);
	KUNIT_ASSERT_EQ(test, es_rows(&s, "e", b2, &attr, &si50), 0);
	KUNIT_EXPECT_EQ(test, b2->rows, 0);
	KUNIT_EXPECT_FALSE(test, attr & 0x40000);
	KUNIT_EXPECT_EQ(test, es_ref48(&s, "e"), 0);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "f2"), 0);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "l"), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_DELETE, "/g", NULL, 0, 0), 0);
	/* a first EA of a file with hard links, a third name, a move of it */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/e/l", "first", 4, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/e/l", "sec", 17, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_LINK, "/e/l", "/e/l2", 0, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/e/l2", "/l3", 0, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/e/l", "/e/l4", 0, 0), 0);
	/* a folder with EAs changes and moves under a new name */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_MKDIR, "/q", NULL, 0, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/q", "one", 3, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/q", "two", 2, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/q", "/e/q2", 0, 0), 0);
	/* a file with EAs over another, given in another case */
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_CREATE, "/m", NULL, 5000, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/m", "mine", 6, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_CREATE, "/e/n", NULL, 5000, 0), 0);
	KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/m", "/e/N", 0, 0), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
	es_strict(test, &s);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, NULL, "l3"), 2);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "l4"), 2);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "f2"), 2);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "q2"), 2);
	KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "e", "N"), 1);
	KUNIT_EXPECT_EQ(test, ws_finish(&s), 0);
	es_strict(test, &s);
	ws_free(&s);
	refs_dev_put(base);
	free(b1);
	free(b2);
}

/*
 * A record so full of EAs that no name row fits any more: a link and a move are
 * refused with ENOSPC and nothing is written, also over a target; with a little
 * less they work
 */
static void wea_steps_tight(struct kunit *test)
{
	static const u32 less[] = { 0, 40, 80, 120, 200, 2000 };
	static const u32 css[] = { 4096, 65536 };
	u32 i, k, refused = 0;

	refs_wea_pad = 8;
	for (k = 0; k < ARRAY_SIZE(css); k++) {
		struct refs_dev *base = NULL;
		struct ws s = {};
		u32 lo = 1, hi = 65000;
		char msg[256];
		int ret;

		KUNIT_ASSERT_EQ(test, es_mkfs("3.14", css[k], &base), 0);
		KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)),
				0);
		KUNIT_ASSERT_EQ(test, es_do(&s, WS_MKDIR, "/d", NULL, 0, 0), 0);
		KUNIT_ASSERT_EQ(test, es_do(&s, WS_CREATE, "/d/old", NULL, 9,
					    0), 0);
		KUNIT_ASSERT_EQ(test, es_do(&s, WS_CREATE, "/f", NULL, 9000,
					    0), 0);
		while (lo < hi) {
			u32 mid = (lo + hi + 1) / 2;

			ret = es_do(&s, WS_EASET, "/f", "big", mid, 0);
			KUNIT_ASSERT_TRUE(test, !ret || ret == -ENOSPC);
			if (ret)
				hi = mid - 1;
			else
				lo = mid;
		}
		KUNIT_EXPECT_GT(test, lo, 1000);
		for (i = 0; i < ARRAY_SIZE(less); i++) {
			bool linked;
			u64 was;

			KUNIT_ASSERT_EQ(test, es_do(&s, WS_EASET, "/f", "big",
						    lo - less[i], 0), 0);
			KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
			was = ws_fingerprint(&s);
			ret = es_do(&s, WS_RENAME, "/f", "/d/OLD", 0, 0);
			KUNIT_EXPECT_TRUE(test, !ret || ret == -ENOSPC);
			KUNIT_ASSERT_FALSE(test, s.w.poisoned);
			if (ret)
				KUNIT_EXPECT_EQ(test, was, ws_fingerprint(&s));
			refused += !!ret;
			if (!i)
				KUNIT_EXPECT_EQ(test, ret, -ENOSPC);
			if (!ret) {
				KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
				KUNIT_EXPECT_EQ(test, es_sizes(test, &s, "d",
							       "OLD"), 1);
				break;
			}
			ret = es_do(&s, WS_LINK, "/f", "/d/l", 0, 0);
			linked = !ret;
			KUNIT_EXPECT_TRUE(test, !ret || ret == -ENOSPC);
			KUNIT_ASSERT_FALSE(test, s.w.poisoned);
			if (linked) {
				KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
				break;
			}
			KUNIT_EXPECT_EQ(test, was, ws_fingerprint(&s));
		}
		/* a name of the linked or moved file goes on changing */
		KUNIT_EXPECT_LT(test, i, (u32)ARRAY_SIZE(less));
		KUNIT_EXPECT_EQ(test, ws_finish(&s), 0);
		es_strict(test, &s);
		ws_free(&s);
		refs_dev_put(base);
	}
	KUNIT_EXPECT_GT(test, refused, 1);
}

/*
 * The same with named streams instead of EAs, at every length near the limit: a
 * record that has no room for the longer key of a 0x40 row is refused before
 * anything is written
 */
static void wea_steps_wide(struct kunit *test)
{
	struct refs_dev *base = NULL;
	struct ws s = {};
	char msg[256];
	u32 v, refused = 0, i;
	u64 was;
	int ret;

	KUNIT_ASSERT_EQ(test, es_mkfs("3.14", 4096, &base), 0);
	for (v = 0; v < 2048; v += 8) {
		KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)),
				0);
		es_do(&s, WS_MKDIR, "/d", NULL, 0, 0);
		es_do(&s, WS_CREATE, "/f", NULL, 9000, 0);
		for (i = 0; i < 2; i++)
			es_do(&s, WS_XSET, "/f", i ? "a" : "b", i ? 1500 : v,
			      0);
		KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
		was = ws_fingerprint(&s);
		for (i = 0; i < 2; i++) {
			ret = es_do(&s, i ? WS_RENAME : WS_LINK, "/f", "/d/g", 0,
				    0);
			KUNIT_EXPECT_FALSE(test, s.w.poisoned);
			if (!ret)
				break;
			KUNIT_EXPECT_EQ(test, ret, -EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, was, ws_fingerprint(&s));
			refused++;
		}
		KUNIT_EXPECT_EQ(test, ws_finish(&s), 0);
		if (refused < 6 || v % 256 == 0)
			es_strict(test, &s);
		ws_free(&s);
	}
	/* of the 256 lengths only the last two before the rows go to a page */
	KUNIT_EXPECT_EQ(test, refused, 4);
	refs_dev_put(base);
}

static void wea_steps_314(struct kunit *test)
{
	steps_314(test, 4096);
	steps_314(test, 65536);
}

/* 3.4 and 3.7: refused before anything is written (FR-001, SC-004) */
static void wea_steps_old(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7" };
	u32 i;

	refs_wea_pad = 8;
	for (i = 0; i < ARRAY_SIZE(vers); i++) {
		struct refs_dev *base = NULL;
		struct ws s = {};
		char msg[256];
		u64 before;

		KUNIT_ASSERT_EQ(test, es_mkfs(vers[i], 4096, &base), 0);
		KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)),
				0);
		KUNIT_ASSERT_EQ(test, es_do(&s, WS_CREATE, "/f", NULL, 10, 0),
				0);
		KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
		before = ws_fingerprint(&s);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/f", "x", 1, 0),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_EADEL, "/f", "x", 0, 0),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, ws_fingerprint(&s), before);
		KUNIT_EXPECT_FALSE(test, s.w.changed);
		ws_free(&s);
		refs_dev_put(base);
	}
}

/*
 * Windows' EAs (REFS_EA_DIR): data, rename, named stream and delete
 * steps on files with EAs keep their rows (FR-003, SC-002 Story 2); a
 * change of Windows' list reads back and checks clean
 */
static void wea_steps_windows(struct kunit *test)
{
	static const char *const imgs[] = { "exp087_after", "exp096_after" };
	const char *dir = getenv("REFS_EA_DIR");
	struct es_blob *b1, *b2;
	u32 i, done = 0;

	if (!dir)
		kunit_skip(test, "REFS_EA_DIR not set");
	refs_wea_pad = 8;
	b1 = calloc(1, sizeof(*b1));
	b2 = calloc(1, sizeof(*b2));
	KUNIT_ASSERT_TRUE(test, b1 && b2);
	for (i = 0; i < ARRAY_SIZE(imgs); i++) {
		struct refs_dev *base = NULL;
		struct refs_ea_set set;
		struct ws s = {};
		char path[4096], msg[256];
		u32 attr, si50;

		snprintf(path, sizeof(path), "%s/%s.raw", dir, imgs[i]);
		if (access(path, R_OK))
			continue;
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &base), 0);
		if (ws_start(&s, base, 0, msg, sizeof(msg))) {
			printf("# wea steps: %s not writable: %s\n", imgs[i], msg);
			ws_free(&s);
			refs_dev_put(base);
			continue;
		}
		KUNIT_ASSERT_EQ(test, es_rows(&s, "ea/one.txt", b1, &attr,
					      &si50), 0);
		KUNIT_EXPECT_GT(test, b1->rows, 0);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_WRITE, "/ea/one.txt", NULL, 10,
					    0), 0);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_APPEND, "/ea/one.txt", NULL,
					    5000, 0), 0);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_XSET, "/ea/one.txt", "s", 40,
					    0), 0);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_RENAME, "/ea/one.txt",
					    "/ea/renamed.txt", 0, 0), 0);
		KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
		es_strict(test, &s);
		KUNIT_ASSERT_EQ(test, es_rows(&s, "ea/renamed.txt", b2, &attr,
					      &si50), 0);
		KUNIT_EXPECT_EQ(test, b1->n, b2->n);
		KUNIT_EXPECT_EQ(test, memcmp(b1->b, b2->b, b1->n), 0);
		/*
		 * Windows' list changed: USER.BIG16000 moves to the end
		 * (F-WR-080); many.txt's record spilled into a page (gap E-3)
		 */
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/ea/big.txt",
					    "user.big16000", 12, 0), 0);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/ea/many.txt",
					    "user.a", 12, 0), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_EASET, "/ea/dir", "user.dir",
					    0, 0), 0);
		KUNIT_EXPECT_EQ(test, es_do(&s, WS_DELETE, "/ea/need.txt", NULL,
					    0, 0), 0);
		KUNIT_EXPECT_EQ(test, ws_finish(&s), 0);
		es_strict(test, &s);
		KUNIT_ASSERT_EQ(test, es_eas(&s, "ea/big.txt", &set), 0);
		KUNIT_EXPECT_EQ(test, set.n, 4);
		if (set.n == 4) {
			KUNIT_EXPECT_EQ(test, set.e[3].name_len, 13);
			KUNIT_EXPECT_EQ(test, memcmp(set.e[3].name,
						     "USER.BIG16000", 13), 0);
			KUNIT_EXPECT_EQ(test, set.e[3].val_len, 12);
			KUNIT_EXPECT_EQ(test, memcmp(set.e[0].name,
						     "USER.BIG32000", 13), 0);
		}
		refs_ea_free(&set);
		KUNIT_ASSERT_EQ(test, es_rows(&s, "ea/dir", b2, &attr, &si50),
				0);
		KUNIT_EXPECT_EQ(test, b2->rows, 0);
		ws_free(&s);
		refs_dev_put(base);
		done++;
	}
	free(b1);
	free(b2);
	if (!done)
		kunit_skip(test, "no EA images in REFS_EA_DIR");
}

/* A u32 of @path's standard information at @off (F-REC-015, F-REC-021) */
static u32 es_si32(struct ws *s, const char *path, u32 off)
{
	struct refs_recval rv;
	struct refs_entry e;
	struct es_view v;
	u32 val = 0xFFFFFFFF;
	u8 nb[1024];

	if (es_open(s, &v))
		return val;
	if (!es_resolve(&v, path, &e, nb) &&
	    !refs_ns_record(v.ns, &e, &rv)) {
		if (rv.len >= 0x28 + off + 4)
			val = refs_le32(rv.val + 0x28 + off);
		refs_recval_free(&rv);
	}
	es_close(&v);
	return val;
}

static int es_mkdev(struct ws *s, const char *path, u32 mode, u32 major,
		    u32 minor)
{
	struct ws_op op = { .kind = WS_MKDEV, .path = path, .a = mode,
			    .b = (u64)major << 32 | minor, .seed = "51",
			    .via = -1 };

	return ws_do(s, &op);
}

/*
 * Device nodes (spec 051, F-WR-134 R-8, F-FEAT-058): on 3.14 the four LX
 * EAs, LX_CHR or LX_BLK and the standard information of Windows' WSL
 * file (attributes 0x40420, +0x50 0x40, +0x24 0x8, +0x54 the tag) in one
 * step, read back by the reader's EA and WSL parsers, strict clean; a
 * mode of another type refused; 3.7 refused with nothing written
 */
static void wea_steps_dev(struct kunit *test)
{
	static const char *const paths[] = { "d/c", "d/b" };
	static const u32 modes[] = { 0020644, 0060600 };
	static const u32 tags[] = { 0x80000025, 0x80000026 };
	struct refs_dev *base = NULL;
	struct refs_ea_wsl w;
	struct refs_ea_set set;
	struct es_blob *b;
	struct ws s = {};
	char msg[256];
	u32 attr, si50, i;
	u64 before;

	refs_wea_pad = 8;
	b = calloc(1, sizeof(*b));
	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_EQ(test, es_mkfs("3.14", 4096, &base), 0);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	KUNIT_ASSERT_EQ(test, es_do(&s, WS_MKDIR, "/d", NULL, 0, 0), 0);
	KUNIT_EXPECT_EQ(test, es_mkdev(&s, "/d/c", modes[0], 1, 3), 0);
	KUNIT_EXPECT_EQ(test, es_mkdev(&s, "/d/b", modes[1], 8, 17), 0);
	KUNIT_EXPECT_EQ(test, es_mkdev(&s, "/d/c", modes[0], 1, 3), -EEXIST);
	KUNIT_EXPECT_EQ(test, es_mkdev(&s, "/d/x", 0100644, 1, 3), -EINVAL);
	KUNIT_ASSERT_EQ(test, ws_commit(&s), 0);
	es_strict(test, &s);
	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		KUNIT_ASSERT_EQ(test, es_rows(&s, paths[i], b, &attr, &si50),
				0);
		KUNIT_EXPECT_EQ(test, attr, 0x40420);
		KUNIT_EXPECT_EQ(test, si50, 0x40);
		KUNIT_EXPECT_EQ(test, b->rows, 2);
		KUNIT_EXPECT_EQ(test, es_si32(&s, paths[i], 0x24), 0x8);
		KUNIT_EXPECT_EQ(test, es_si32(&s, paths[i], 0x54), tags[i]);
		KUNIT_ASSERT_EQ(test, es_eas(&s, paths[i], &set), 0);
		KUNIT_EXPECT_EQ(test, set.n, 4);
		KUNIT_EXPECT_EQ(test, set.packed, 0x40);
		if (set.n == 4)
			KUNIT_EXPECT_EQ(test, memcmp(set.e[3].name, "$LXDEV",
						     6), 0);
		refs_ea_wsl(&set, &w);
		KUNIT_EXPECT_EQ(test, w.have, 0xF);
		KUNIT_EXPECT_EQ(test, w.mode, modes[i]);
		KUNIT_EXPECT_EQ(test, w.dev_major, i ? 8 : 1);
		KUNIT_EXPECT_EQ(test, w.dev_minor, i ? 17 : 3);
		refs_ea_free(&set);
	}
	ws_free(&s);
	refs_dev_put(base);

	base = NULL;
	memset(&s, 0, sizeof(s));
	KUNIT_ASSERT_EQ(test, es_mkfs("3.7", 4096, &base), 0);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	before = ws_fingerprint(&s);
	KUNIT_EXPECT_EQ(test, es_mkdev(&s, "/c", modes[0], 1, 3), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, ws_fingerprint(&s), before);
	KUNIT_EXPECT_FALSE(test, s.w.changed);
	ws_free(&s);
	refs_dev_put(base);
	free(b);
}

static struct kunit_case refs_wea_steps_cases[] = {
	KUNIT_CASE(wea_steps_314),
	KUNIT_CASE(wea_steps_tight),
	KUNIT_CASE(wea_steps_wide),
	KUNIT_CASE(wea_steps_old),
	KUNIT_CASE(wea_steps_windows),
	KUNIT_CASE(wea_steps_dev),
	{}
};

static struct kunit_suite refs_wea_steps_suite = {
	.name = "refs_wea_steps",
	.test_cases = refs_wea_steps_cases,
};

kunit_test_suite(refs_wea_steps_suite);
