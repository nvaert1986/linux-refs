// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wmvdir_steps_test.c - a folder moves to another folder under a new
 * name in one rename (spec 060 part A), and a file is renamed over a name
 * given in another case (part B, F-WR-144), through the writer session on
 * new volumes of every version the writer knows. The rows are those of a
 * move and a rename, or of a delete and a rename, one after the other; what
 * is refused changes nothing; a cut after every write, a write that fails,
 * no memory and a full volume leave the old name or the new one, never both
 * or none. Invented names only. Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_record.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wver.h"
#include "tests/refs_build.h"
#include "tests/refs_wstep.h"

struct mv_vol {
	const char *ver;
	u32 cs;
};

static const struct mv_vol mv_vols[] = {
	{ "3.1", 4096 }, { "3.4", 4096 }, { "3.7", 4096 }, { "3.14", 4096 },
	{ "3.4", 65536 }, { "3.7", 65536 }, { "3.14", 65536 },
	{ "1.1", 65536 }, { "1.2", 65536 },
};

/*
 * The 64 KiB volumes of 3.x: the same path as at 4 KiB for the slow cases
 * about a place where something fails
 */
static bool again_64k(const struct mv_vol *v)
{
	return v->ver[0] == '3' && v->cs != 4096;
}

static bool is_1x(const struct mv_vol *v)
{
	return v->ver[0] == '1';
}

/* A new volume, unlinked at once: the device keeps it open */
static struct refs_dev *mv_mkvol(struct kunit *test, const struct mv_vol *v)
{
	char path[512], err[512] = "", cs[16];
	const char *const argv[] = { "mkfs.refs", "-q", "-V", v->ver, "-c", cs,
				     "--size", "2080374784", path, NULL };
	struct refs_mkfs_layout l;
	struct refs_mkfs_target t;
	struct refs_mkfs_opts o;
	struct refs_dev *dev = NULL;
	struct refs_mkfs_in in;
	int fd;

	if (is_1x(v)) {
		u64 bytes;
		u8 *img = rb_v1x_volume_of(v->ver[2] - '0', RB_V1X_OK, 3, &bytes);

		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
		refs_free(img);
		return dev;
	}
	snprintf(cs, sizeof(cs), "%u", v->cs);
	snprintf(path, sizeof(path), "%s/wmvdir-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(ARRAY_SIZE(argv) - 1,
						   (char *const *)argv, &o, err,
						   sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err,
						  sizeof(err)), 0);
	in = (struct refs_mkfs_in){ .minor = o.minor, .target_bytes = t.bytes,
				    .cluster_size = o.cluster_size,
				    .sector_size = t.sector_size,
				    .min_containers = o.min_containers };
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_build(&o, &t, &l, err, sizeof(err)), 0);
	refs_mkfs_layout_free(&l);
	KUNIT_EXPECT_EQ(test, refs_filedev_open(path, &dev), 0);
	unlink(path);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	return dev;
}

/* One operation at second @at of the session's clock */
static int mv_do(struct ws *s, u32 at, enum ws_kind k, const char *path,
		 const char *dst, u64 a)
{
	struct ws_op op = { .kind = k, .path = path, .dst = dst, .a = a,
			    .seed = "60", .via = -1 };

	s->index = at;
	return ws_do(s, &op);
}

#define MV_OK(at, k, path, dst, a) \
	KUNIT_ASSERT_EQ(test, mv_do(s, at, WS_##k, path, dst, a), 0)

/* /a/dir with a file, an empty folder and a deep tree; /b with neighbours */
static void mv_stock(struct kunit *test, struct ws *s, struct refs_dev *dev)
{
	char msg[256] = "";
	int ret;

	memset(s, 0, sizeof(*s));
	ret = ws_start(s, dev, 0, msg, sizeof(msg));
	KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s", msg);
	KUNIT_ASSERT_EQ(test, ret, 0);
	MV_OK(1, MKDIR, "/a", NULL, 0);
	MV_OK(1, MKDIR, "/b", NULL, 0);
	MV_OK(2, MKDIR, "/a/dir", NULL, 0);
	MV_OK(2, MKDIR, "/a/dir/none", NULL, 0);
	MV_OK(3, MKDIR, "/a/dir/s1", NULL, 0);
	MV_OK(3, MKDIR, "/a/dir/s1/s2", NULL, 0);
	MV_OK(3, MKDIR, "/a/dir/s1/s2/s3", NULL, 0);
	MV_OK(4, CREATE, "/a/dir/f", NULL, 70000);
	MV_OK(4, CREATE, "/a/dir/s1/s2/s3/deep", NULL, 3000);
	MV_OK(5, CREATE, "/a/near", NULL, 100);
	MV_OK(5, CREATE, "/b/file", NULL, 100);
	MV_OK(5, MKDIR, "/b/empty", NULL, 0);
	MV_OK(5, MKDIR, "/b/full", NULL, 0);
	MV_OK(5, CREATE, "/b/full/x", NULL, 10);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
}

/* A volume opened to look at it */
struct mv_look {
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
};

static bool mv_open(struct mv_look *l, struct refs_dev *dev)
{
	memset(l, 0, sizeof(*l));
	l->dev = dev;
	return !refs_volume_open(dev, NULL, &l->vol) &&
	       !refs_ns_open(l->vol, &l->ns);
}

static void mv_close(struct mv_look *l)
{
	refs_ns_close(l->ns);
	refs_volume_close(l->vol);
}

static int mv_find(struct mv_look *l, const char *path, struct refs_entry *e)
{
	static u8 nb[1024];
	u8 p16[1024];
	u16 i, n = strlen(path);

	for (i = 0; i < n; i++)
		refs_put_le16(p16 + 2 * i, (u8)path[i]);
	return refs_ns_resolve(l->ns, p16, n, e, nb);
}

/* The strict checker and a full read of @dev */
static void mv_good(struct kunit *test, struct refs_dev *dev, const char *what,
		    u32 n)
{
	struct ws_check c = {};

	ws_check_dev(dev, NULL, true, &c);
	KUNIT_EXPECT_TRUE(test, c.opened);
	KUNIT_EXPECT_TRUE(test, c.strict_run);
	KUNIT_EXPECT_EQ_MSG(test, c.errors, 0, "%s %u: %s", what, n, c.first);
	KUNIT_EXPECT_EQ_MSG(test, c.read_errors, 0, "%s %u: %s", what, n,
			    c.first);
}

/*
 * @dev is whole and has the tree of /a/dir under one of @old and @new: 0 or
 * 1, else -1
 */
static int mv_side(struct kunit *test, struct refs_dev *dev, const char *old,
		   const char *new, const char *what, u32 n)
{
	static const char *const in[] = { "", "/f", "/none", "/s1/s2/s3/deep" };
	struct mv_look l;
	struct refs_entry e;
	u32 i, k, got[2] = {};
	char p[600];

	mv_good(test, dev, what, n);
	KUNIT_ASSERT_TRUE(test, mv_open(&l, dev));
	for (k = 0; k < 2; k++)
		for (i = 0; i < ARRAY_SIZE(in); i++) {
			snprintf(p, sizeof(p), "%s%s", (k ? new : old) + 1, in[i]);
			got[k] += !mv_find(&l, p, &e);
		}
	mv_close(&l);
	KUNIT_EXPECT_EQ_MSG(test, got[0] + got[1], (u32)ARRAY_SIZE(in),
			    "%s %u: %u under the old name, %u under the new",
			    what, n, got[0], got[1]);
	if (got[0] + got[1] != ARRAY_SIZE(in) || (got[0] && got[1]))
		return -1;
	return !!got[1];
}

static int mv_side_now(struct kunit *test, struct ws *s, const char *old,
		       const char *new, const char *what)
{
	struct refs_dev *view = NULL;
	int ret;

	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	ret = mv_side(test, view, old, new, what, 0);
	refs_dev_put(view);
	return ret;
}

/*
 * The rows of tables, one after the other; of a folder's own record whose
 * rows are in a page (3.1) the rows, not the place of that page
 */
struct mv_rows {
	struct mv_look *l;
	u64 id;
	u8 *buf;
	size_t len, cap;
	u32 n;
};

static int mv_keep(void *ctx, const struct refs_row *row)
{
	struct mv_rows *r = ctx;
	u32 vlen = row->val_len;
	bool paged = refs_le16(row->key) == 0x10 && vlen > 0x100 &&
		     row->val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF];
	size_t need;

	if (paged)
		vlen = REFS_REC_IHDR_OFF;
	need = r->len + 8 + row->key_len + vlen;
	if (need > r->cap) {
		u8 *p = realloc(r->buf, 2 * need);

		if (!p)
			return -ENOMEM;
		r->buf = p;
		r->cap = 2 * need;
	}
	refs_put_le16(r->buf + r->len, row->key_len);
	refs_put_le16(r->buf + r->len + 2, row->flags);
	refs_put_le32(r->buf + r->len + 4, vlen);
	memcpy(r->buf + r->len + 8, row->key, row->key_len);
	memcpy(r->buf + r->len + 8 + row->key_len, row->val, vlen);
	r->len = need;
	r->n++;
	if (paged) {
		struct refs_tree t = { .pc = &r->l->vol->pc,
				       .cmap = &r->l->vol->cmap,
				       .table_id = r->id, .emb = row->val,
				       .emb_len = row->val_len };

		return refs_tree_iter(&t, mv_keep, r, NULL);
	}
	return 0;
}

/* The first byte that differs, -1 for none */
static long mv_differs(const struct mv_rows *a, const struct mv_rows *b)
{
	size_t i;

	for (i = 0; i < a->len && i < b->len; i++)
		if (a->buf[i] != b->buf[i])
			return (long)i;
	return a->len == b->len ? -1 : (long)i;
}

static void mv_table(struct kunit *test, struct mv_look *l, u64 id,
		     struct mv_rows *r)
{
	struct refs_tree t = { .pc = &l->vol->pc, .cmap = &l->vol->cmap,
			       .table_id = id };
	struct refs_object o;

	KUNIT_ASSERT_EQ(test, refs_obj_lookup(l->vol, id, &o), 0);
	t.root = &o.root;
	r->l = l;
	r->id = id;
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, mv_keep, r, NULL), 0);
}

/*
 * Rename @from to @to, over @via first when it is given, all at second @at
 * in one transaction. @r: the rows of the root, /a, /b and the folder, @t: the
 * change times of the folder in its row and in its record after it
 */
static void mv_rows_of(struct kunit *test, struct refs_dev *base,
		       const char *from, const char *via, const char *to, u32 at,
		       struct mv_rows *r, u64 t[2])
{
	static const char *const dirs[] = { "a", "b" };
	struct ws *s = calloc(1, sizeof(*s));
	struct refs_dev *view = NULL;
	struct refs_recval rv;
	struct refs_record rec;
	struct refs_entry e;
	struct mv_look l;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, s);
	mv_stock(test, s, base);
	if (via)
		MV_OK(at, RENAME, from, via, 0);
	MV_OK(at, RENAME, via ? via : from, to, 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	mv_good(test, view, to, at);
	KUNIT_ASSERT_TRUE(test, mv_open(&l, view));
	mv_table(test, &l, REFS_NS_ROOT, r);
	for (i = 0; i < ARRAY_SIZE(dirs); i++) {
		KUNIT_ASSERT_EQ(test, mv_find(&l, dirs[i], &e), 0);
		mv_table(test, &l, e.dir_id, r);
	}
	KUNIT_ASSERT_EQ(test, mv_find(&l, to + 1, &e), 0);
	mv_table(test, &l, e.dir_id, r);
	t[0] = e.rec.t.change;
	KUNIT_ASSERT_EQ(test, refs_ns_record(l.ns, &e, &rv), 0);
	KUNIT_EXPECT_EQ(test, refs_record_parse_ex(rv.val, rv.len, REFS_REC_DIR,
						   rv.rec.v1x, &rec), 0);
	t[1] = rec.t.change;
	refs_recval_free(&rv);
	mv_close(&l);
	refs_dev_put(view);
	ws_free(s);
	free(s);
}

/*
 * The rows after one rename are those of a move and then a rename, and of a
 * rename and then a move, at the same time (F-WR-045 s2 and s6). The change
 * time of the folder: the rename's on 3.14 (F-WR-113, F-WR-129, F-WR-145),
 * else as it was; a move under the same name keeps it everywhere (F-WR-045
 * s6, Q-129).
 */
static void wmvdir_rows(struct kunit *test)
{
	const u64 made = WS_CLOCK_BASE + 5 * WS_TICK;
	const u64 then = WS_CLOCK_BASE + 21 * WS_TICK;
	u32 i, k;

	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		static const char *const via[] = { NULL, "/b/dir", "/a/other" };
		struct refs_dev *base = mv_mkvol(test, v);
		struct mv_rows r[ARRAY_SIZE(via)] = {}, plain = {};
		bool v14 = !strcmp(v->ver, "3.14");
		u64 t[2];

		for (k = 0; k < ARRAY_SIZE(via); k++) {
			mv_rows_of(test, base, "/a/dir", via[k], "/b/other", 20,
				   &r[k], t);
			KUNIT_EXPECT_EQ_MSG(test, t[0], v14 ? then : made,
					    "%s, way %u", v->ver, k);
			KUNIT_EXPECT_EQ_MSG(test, t[1], v14 ? then : made,
					    "%s, way %u", v->ver, k);
			KUNIT_EXPECT_GT(test, r[k].n, 10);
			KUNIT_EXPECT_EQ_MSG(test, r[k].len, r[0].len,
					    "%s, way %u", v->ver, k);
			if (mv_differs(&r[k], &r[0]) >= 0)
				printf("        # %s/%u, way %u: byte %ld\n",
				       v->ver, v->cs, k,
				       mv_differs(&r[k], &r[0]));
			KUNIT_EXPECT_EQ(test, mv_differs(&r[k], &r[0]), -1);
		}
		mv_rows_of(test, base, "/a/dir", NULL, "/b/dir", 20, &plain, t);
		KUNIT_EXPECT_EQ_MSG(test, t[0], made, "%s, a move", v->ver);
		KUNIT_EXPECT_EQ_MSG(test, t[1], made, "%s, a move", v->ver);
		free(plain.buf);
		for (k = 0; k < ARRAY_SIZE(via); k++)
			free(r[k].buf);
		refs_dev_put(base);
	}
	refs_wver_test_old = false;
}

/* A refused rename: its answer, and nothing changed in the transaction */
static void mv_no(struct kunit *test, struct ws *s, const struct mv_vol *v,
		  const char *from, const char *to, u64 flags, int want)
{
	u64 was = ws_fingerprint(s);
	int ret = mv_do(s, 30, WS_RENAME, from, to, flags);

	KUNIT_EXPECT_EQ_MSG(test, ret, want, "%s/%u: %s to %s", v->ver, v->cs,
			    from, to);
	KUNIT_EXPECT_EQ_MSG(test, ws_fingerprint(s), was, "%s/%u: %s to %s",
			    v->ver, v->cs, from, to);
}

/*
 * The core itself asked, without what the VFS and the drivers sort out before
 * it: a rename between two names of one file changes nothing, whatever the case
 */
static void ov_same(struct kunit *test, struct ws *s)
{
	static const char *const names[][2] = {
		{ "a/hard", "b/file" }, { "a/hard", "b/FILE" },
		{ "b/file", "a/Hard" }, { "b/file", "b/OTHER" },
		{ "b/other", "b/file" },
	};
	u64 was, dirs[2];
	struct refs_dev *view = NULL;
	struct refs_entry e;
	struct mv_look l;
	u32 i, k, n;

	MV_OK(31, LINK, "/b/file", "/b/other", 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	KUNIT_ASSERT_TRUE(test, mv_open(&l, view));
	KUNIT_ASSERT_EQ(test, mv_find(&l, "a", &e), 0);
	dirs[0] = e.dir_id;
	KUNIT_ASSERT_EQ(test, mv_find(&l, "b", &e), 0);
	dirs[1] = e.dir_id;
	mv_close(&l);
	refs_dev_put(view);
	was = ws_fingerprint(s);
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		struct refs_wns_ctx c;
		u8 n16[2][64];
		u64 d[2];
		int ret;

		for (k = 0; k < 2; k++) {
			d[k] = dirs[names[i][k][0] == 'b'];
			for (n = 0; names[i][k][n + 2]; n++)
				refs_put_le16(n16[k] + 2 * n,
					      (u8)names[i][k][n + 2]);
		}
		refs_wsess_ctx(&s->w, &c);
		ret = d[0] == d[1] ?
		      refs_wns_rename(s->w.tx, &c, d[0], n16[0],
				      strlen(names[i][0]) - 2, n16[1],
				      strlen(names[i][1]) - 2, s->now) :
		      refs_wns_move(s->w.tx, &c, d[0], n16[0],
				    strlen(names[i][0]) - 2, d[1], n16[1],
				    strlen(names[i][1]) - 2, s->now);
		KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s to %s", names[i][0],
				    names[i][1]);
		KUNIT_EXPECT_EQ(test, ws_fingerprint(s), was);
	}
	MV_OK(31, DELETE, "/b/other", NULL, 0);
}

/* What works and what is refused, on every version */
static void wmvdir_cases(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	char name[300], deep[300];
	u32 i, k;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	memcpy(name, "/a/dir/s1/", 10);
	memset(name + 10, 'n', 255);
	name[265] = 0;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		struct refs_dev *base = mv_mkvol(test, v);
		const bool v1x = is_1x(v);
		struct ws_op op = { .kind = WS_HOLD, .path = "/b/file",
				    .via = 0 };

		mv_stock(test, s, base);
		/* into itself and below itself */
		mv_no(test, s, v, "/a/dir", "/a/dir/self", 0, -EINVAL);
		mv_no(test, s, v, "/a/dir", "/A/DIR/s1/s2/s3/x", 0, -EINVAL);
		/* a name that exists: a file, a full folder, no replace */
		mv_no(test, s, v, "/a/dir", "/b/file", 0, -ENOTDIR);
		mv_no(test, s, v, "/a/dir", "/b/full", 0,
		      v1x ? -ENOTEMPTY : -EOPNOTSUPP);
		mv_no(test, s, v, "/a/dir", "/b/empty", WS_NOREPLACE, -EEXIST);
		if (!v1x)
			mv_no(test, s, v, "/a/dir", "/b/empty", 0, -EOPNOTSUPP);
		/* the ancestors of the folder, and bad names */
		mv_no(test, s, v, "/a/dir/s1", "/a", 0, -ENOTEMPTY);
		mv_no(test, s, v, "/a/dir", "/b/dot.", 0, -EINVAL);
		mv_no(test, s, v, "/a/gone", "/b/other", 0, -ENOENT);

		/* folders over names in another case */
		mv_no(test, s, v, "/a/dir", "/b/FILE", 0, -ENOTDIR);
		mv_no(test, s, v, "/a/near", "/b/EMPTY", 0, -EISDIR);
		mv_no(test, s, v, "/a/near", "/b/FILE", WS_NOREPLACE, -EEXIST);
		if (!v1x)
			mv_no(test, s, v, "/a/dir", "/b/EMPTY", 0, -EOPNOTSUPP);
		/* an open and a read-only target, another case or not */
		KUNIT_ASSERT_EQ(test, ws_do(s, &op), 0);
		mv_no(test, s, v, "/a/near", "/b/file", 0, -EBUSY);
		mv_no(test, s, v, "/a/near", "/b/FILE", 0, -EBUSY);
		op.kind = WS_CLOSE;
		KUNIT_ASSERT_EQ(test, ws_do(s, &op), 0);
		MV_OK(31, SETATTR, "/b/file", NULL, 1);
		mv_no(test, s, v, "/a/near", "/b/file", 0, -EPERM);
		mv_no(test, s, v, "/a/near", "/b/FILE", 0, -EPERM);
		MV_OK(31, SETATTR, "/b/file", NULL, 0);
		if (!v1x && strcmp(v->ver, "3.4") && strcmp(v->ver, "3.1")) {
			MV_OK(31, LINK, "/b/file", "/a/hard", 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			/* names of one file: nothing to do (POSIX) */
			mv_no(test, s, v, "/a/hard", "/b/file", 0, 0);
			mv_no(test, s, v, "/a/hard", "/b/FILE", 0, 0);
			mv_no(test, s, v, "/b/file", "/a/HARD", 0, 0);
			ov_same(test, s);
			MV_OK(31, DELETE, "/a/hard", NULL, 0);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir", "/b/other",
						  "refused"), 0);

		/* its own name in another case, in another folder and back */
		MV_OK(32, RENAME, "/a/dir", "/b/DIR", 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir", "/b/DIR",
						  "case"), 1);
		MV_OK(33, RENAME, "/b/dir", "/a/dir", 0);
		/* used in the same transaction, moved again, up and down */
		MV_OK(34, RENAME, "/a/dir", "/b/other", 0);
		MV_OK(35, CREATE, "/b/other/new", NULL, 5000);
		MV_OK(35, RENAME, "/b/other/f", "/a/f2", 0);
		MV_OK(35, RENAME, "/a/f2", "/b/other/f", 0);
		MV_OK(36, RENAME, "/b/other", "/top", 0);
		MV_OK(37, RENAME, "/top", "/b/full/low", 0);
		MV_OK(38, MKDIR, "/a/dir", NULL, 0);
		MV_OK(39, RMDIR, "/a/dir", NULL, 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir",
						  "/b/full/low", "again"), 1);
		/* a child up out of the tree, then its old parent below it */
		MV_OK(40, RENAME, "/b/full/low/s1", "/up", 0);
		MV_OK(41, RENAME, "/b/full/low", "/up/s2/s3/under", 0);
		MV_OK(42, RENAME, "/up", "/b/full/back", 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		MV_OK(43, RENAME, "/b/full/back/s2/s3/under", "/a/dir", 0);
		MV_OK(44, RENAME, "/b/full/back", "/a/dir/s1", 0);
		/* the longest name, to a parent deep down and out again */
		snprintf(deep, sizeof(deep), "/b/%s", name + 10);
		MV_OK(45, RENAME, "/a/dir/none", name, 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		MV_OK(46, RENAME, name, deep, 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		MV_OK(47, RENAME, deep, "/a/dir/none", 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir", "/b/other",
						  "home"), 0);
		/* enough neighbours for tables of two levels, then in and out */
		for (k = 0; k < 300; k++) {
			snprintf(name + 280, 20, "/b/n%03u", k);
			MV_OK(50, MKDIR, name + 280, NULL, 0);
		}
		MV_OK(51, RENAME, "/a/dir", "/b/n150x", 0);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir", "/b/n150x",
						  "many"), 1);
		MV_OK(52, RENAME, "/b/n150x", "/a/dir", 0);
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir", "/b/n150x",
						  "end"), 0);
		ws_free(s);
		refs_dev_put(base);
	}
	free(s);
	refs_wver_test_old = false;
}

/* Lengths of the new name: short, and one whose row needs a leaf on 3.x */
static const u16 mv_len[] = { 5, 200 };

static const char *mv_new(char *buf, u32 k)
{
	memcpy(buf, "/b/", 3);
	memset(buf + 3, 'o', mv_len[k]);
	buf[3 + mv_len[k]] = 0;
	return buf;
}

/*
 * A power cut at every write of the move's commit, with what was not flushed
 * kept, lost and torn: the old name or the new one, and once the commit is
 * on the disk only the new one
 */
static void wmvdir_cuts(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	char new[300];
	u32 i, j, k, loss, sides[2];

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		struct refs_dev *base = mv_mkvol(test, v), *cut;

		for (k = 0; k < ARRAY_SIZE(mv_len); k++) {
			u32 from, to;

			mv_stock(test, s, base);
			from = refs_wdev_nevents(s->rec);
			mv_new(new, k);
			MV_OK(20, RENAME, "/a/dir", new, 0);
			KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
			to = refs_wdev_nevents(s->rec);
			KUNIT_EXPECT_GT(test, to, from + 3);
			memset(sides, 0, sizeof(sides));
			for (j = from; j <= to; j++)
				for (loss = WS_LOSS_NONE; loss <= WS_LOSS_TEAR;
				     loss++) {
					int side;

					cut = NULL;
					KUNIT_ASSERT_EQ(test, ws_cut(s->rec, base,
								     j, j + 1, loss,
								     512, &cut), 0);
					side = mv_side(test, cut, "/a/dir", new,
						       v->ver, j);
					if (j == from)
						KUNIT_EXPECT_EQ(test, side, 0);
					if (j == to)
						KUNIT_EXPECT_EQ(test, side, 1);
					if (side >= 0)
						sides[side]++;
					refs_dev_put(cut);
				}
			KUNIT_EXPECT_GT(test, sides[0], 0);
			KUNIT_EXPECT_GT(test, sides[1], 0);
			printf("        # %s/%u, name of %u: %u cuts old, %u new\n",
			       v->ver, v->cs, mv_len[k], sides[0], sides[1]);
			ws_free(s);
		}
		refs_dev_put(base);
	}
	free(s);
	refs_wver_test_old = false;
}

/* A write or flush of the commit fails; no memory at any place of the move */
static void wmvdir_fails(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	char new[300];
	u32 i, k;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		struct refs_dev *base;
		u32 n, refused = 0, stopped = 0;
		int ret = -EIO;

		if (again_64k(v))
			continue;
		base = mv_mkvol(test, v);
		for (n = 0; ret; n++) {
			mv_stock(test, s, base);
			refs_wdev_fail_at(s->rec, refs_wdev_nevents(s->rec) + n);
			MV_OK(20, RENAME, "/a/dir", "/b/other", 0);
			ret = ws_commit(s);
			if (ret) {
				KUNIT_EXPECT_EQ(test, ret, -EIO);
				KUNIT_EXPECT_TRUE(test, s->w.poisoned);
			}
			KUNIT_EXPECT_GE(test, mv_side_now(test, s, "/a/dir",
							  "/b/other", v->ver), 0);
			ws_free(s);
		}
		KUNIT_EXPECT_GT(test, n, 4);
		for (k = 0; k < ARRAY_SIZE(mv_len); k++) {
			mv_new(new, k);
			ret = -ENOMEM;
			for (n = 0; ret; n += 1 + n / 4) {
				u64 was;

				mv_stock(test, s, base);
				was = ws_fingerprint(s);
				refs_user_fail_alloc_after((int)n);
				ret = mv_do(s, 20, WS_RENAME, "/a/dir", new, 0);
				refs_user_fail_alloc_after(-1);
				if (ret && s->w.poisoned) {
					stopped++;
				} else {
					if (ret)
						KUNIT_EXPECT_EQ(test, was,
								ws_fingerprint(s));
					refused += !!ret;
					KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
				}
				KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir",
								  new, v->ver),
						!ret);
				ws_free(s);
			}
		}
		printf("        # %s/%u: no memory: %u times refused, %u stopped\n",
		       v->ver, v->cs, refused, stopped);
		refs_dev_put(base);
	}
	free(s);
	refs_wver_test_old = false;
}

/* The session's allocator, which runs dry after @mv_left more takes */
static const struct refs_walloc_ops *mv_al;
static struct refs_walloc_ops mv_dry;
static u32 mv_left;

static int mv_take(void *ctx, enum refs_walloc_kind k, u32 n,
		   struct refs_w1x_own *own, struct refs_walloc_place *out)
{
	if (!mv_left)
		return -ENOSPC;
	mv_left--;
	return mv_al->take(ctx, k, n, own, out);
}

/*
 * No cluster at the n-th take of the move or of its commit, one place after
 * the other: refused with nothing changed, or the writer stops and the
 * volume has the old name
 */
static void wmvdir_dry(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	char new[300];
	u32 i, k, n;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		struct refs_dev *base;

		if (again_64k(v))
			continue;
		base = mv_mkvol(test, v);
		for (k = 0; k < ARRAY_SIZE(mv_len); k++) {
			int ret = -ENOSPC;

			mv_new(new, k);
			for (n = 0; ret; n++) {
				KUNIT_ASSERT_TRUE(test, n < 200);
				mv_stock(test, s, base);
				/* a change opens the transaction */
				MV_OK(19, SETTIME, "/a/near", NULL, 0);
				mv_al = s->w.tx->al;
				mv_dry = *mv_al;
				mv_dry.take = mv_take;
				s->w.tx->al = &mv_dry;
				mv_left = n;
				ret = mv_do(s, 20, WS_RENAME, "/a/dir", new, 0);
				if (!ret)
					ret = ws_commit(s);
				if (ret)
					KUNIT_EXPECT_TRUE(test, ret == -ENOSPC ||
							  ret == -EIO);
				KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir",
								  new, v->ver),
						!ret);
				ws_free(s);
			}
			KUNIT_EXPECT_GT(test, n, 3);
			printf("        # %s/%u, name of %u: %u takes\n", v->ver,
			       v->cs, mv_len[k], n - 1);
		}
		refs_dev_put(base);
	}
	free(s);
	refs_wver_test_old = false;
}

/*
 * A full volume: the move is done from the margin (037 FR-015) or refused
 * with ENOSPC and nothing changed, never stopped, again and again
 */
static void wmvdir_full(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	u32 i, k;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		struct refs_dev *base;
		u32 done = 0, full = 0, made = 0;
		bool there = false;
		u64 size, step;
		char p[300];
		int ret = 0;

		if (again_64k(v))
			continue;
		base = mv_mkvol(test, v);
		mv_stock(test, s, base);
		MV_OK(10, CREATE, "/fill", NULL, 10);
		for (size = 0, step = 16U << 20; step >= v->cs; step /= 2) {
			struct ws_op op = { .kind = WS_FALLOC, .path = "/fill",
					    .via = -1 };

			for (ret = 0; !ret; size += ret ? 0 : step) {
				op.a = size + step;
				ret = ws_do(s, &op);
			}
			KUNIT_ASSERT_EQ(test, ret, -ENOSPC);
		}
		for (ret = 0; !ret && made < 20000; made++) {
			snprintf(p, sizeof(p), "/a/m%05u", made);
			ret = mv_do(s, 11, WS_CREATE, p, NULL, 5000);
		}
		KUNIT_EXPECT_EQ_MSG(test, ret, -ENOSPC, "%s: %u files", v->ver,
				    made);
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		for (k = 0; k < 40; k++) {
			const char *a = "/a/dir";
			u64 was = ws_fingerprint(s);

			mv_new(p, 1);
			ret = mv_do(s, 12 + k, WS_RENAME, there ? p : a,
				    there ? a : p, 0);
			KUNIT_ASSERT_TRUE(test, !ret || ret == -ENOSPC);
			KUNIT_ASSERT_FALSE(test, s->w.poisoned);
			if (ret) {
				full++;
				KUNIT_EXPECT_EQ(test, ws_fingerprint(s), was);
			} else {
				done++;
				there = !there;
			}
			if (k % 3 == 2)
				KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		}
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, mv_side_now(test, s, "/a/dir", mv_new(p, 1),
						  v->ver), there);
		printf("        # %s/%u: %u files to full, %u moves, %u ENOSPC\n",
		       v->ver, v->cs, made, done, full);
		KUNIT_EXPECT_GT(test, done, 0);
		ws_free(s);
		refs_dev_put(base);
	}
	free(s);
	refs_wver_test_old = false;
}

/*
 * Below or not is asked of the folders as they are now, not as they were at
 * the last commit: a child moves out and its old parent goes below it in
 * one transaction, and what went below it before may take it in (FR-005)
 */
static void wmvdir_turn(struct kunit *test)
{
	struct ws *s = calloc(1, sizeof(*s));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, s);
	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		struct refs_dev *base = mv_mkvol(test, &mv_vols[i]);
		struct refs_dev *view = NULL;

		mv_stock(test, s, base);
		/* moves alone, no new names */
		MV_OK(20, RENAME, "/a/dir/s1", "/s1", 0);
		MV_OK(21, RENAME, "/a/dir", "/s1/s2/dir", 0);
		mv_no(test, s, &mv_vols[i], "/s1", "/s1/s2/dir/s1", 0, -EINVAL);
		MV_OK(22, RENAME, "/s1/s2/dir", "/b/dir", 0);
		MV_OK(23, RENAME, "/s1", "/b/dir/s1", 0);
		/* and with new names */
		MV_OK(24, RENAME, "/b/dir/s1", "/b/up", 0);
		MV_OK(25, RENAME, "/b/dir", "/b/up/s2/down", 0);
		MV_OK(26, RENAME, "/b/up/s2/down", "/a/dir", 0);
		MV_OK(27, RENAME, "/b/up", "/a/dir/s1", 0);
		KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
		KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
		KUNIT_EXPECT_EQ(test, mv_side(test, view, "/a/dir", "/b/up",
					      mv_vols[i].ver, 0), 0);
		refs_dev_put(view);
		ws_free(s);
		refs_dev_put(base);
	}
	free(s);
	refs_wver_test_old = false;
}

/* ---- a target whose name is given in another case (F-WR-144) ---- */

struct ov_case {
	const char *from;
	const char *to;
	const char *gone;	/* the target by its own name */
	bool links;		/* 3.7 and 3.14 only */
	bool folder;		/* 1.x only (F-V1X-053) */
};

static const struct ov_case ov_cases[] = {
	{ "/b/second", "/b/FILE", "/b/file", false, false },
	{ "/a/near", "/b/FILE", "/b/file", false, false },
	/* the target has /a/hard too */
	{ "/b/second", "/b/TWO", "/b/two", true, false },
	{ "/a/near", "/b/TWO", "/b/two", true, false },
	/* the source has two names */
	{ "/a/lone", "/a/NEAR", "/a/near", true, false },
	{ "/a/lone", "/b/FILE", "/b/file", true, false },
	/* both have */
	{ "/a/lone", "/a/HARD", "/a/hard", true, false },
	{ "/a/dir", "/b/EMPTY", "/b/empty", false, true },
	{ "/b/full", "/b/EMPTY", "/b/empty", false, true },
};

static bool ov_applies(const struct mv_vol *v, const struct ov_case *c)
{
	if (c->links)
		return !strcmp(v->ver, "3.7") || !strcmp(v->ver, "3.14");
	return !c->folder || is_1x(v);
}

static void ov_stock(struct kunit *test, struct ws *s, struct refs_dev *dev,
		     const struct ov_case *c)
{
	mv_stock(test, s, dev);
	MV_OK(6, CREATE, "/b/second", NULL, 9000);
	if (c->links) {
		MV_OK(6, CREATE, "/b/two", NULL, 6000);
		MV_OK(7, LINK, "/b/two", "/a/hard", 0);
		MV_OK(7, CREATE, "/a/lone", NULL, 7000);
		MV_OK(8, LINK, "/a/lone", "/b/lone2", 0);
	}
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
}

/* The rows of all folders that take part */
static void ov_rows(struct kunit *test, struct refs_dev *base,
		    const struct ov_case *c, bool apart, struct mv_rows *r)
{
	static const char *const dirs[] = { "a", "b", "b/full", "a/dir" };
	struct ws *s = calloc(1, sizeof(*s));
	struct refs_dev *view = NULL;
	struct refs_entry e;
	struct mv_look l;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, s);
	ov_stock(test, s, base, c);
	if (apart)
		KUNIT_ASSERT_EQ(test, mv_do(s, 20, c->folder ? WS_RMDIR :
					    WS_DELETE, c->gone, NULL, 0), 0);
	MV_OK(20, RENAME, c->from, c->to, 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	mv_good(test, view, c->to, apart);
	KUNIT_ASSERT_TRUE(test, mv_open(&l, view));
	KUNIT_EXPECT_NE(test, mv_find(&l, c->from + 1, &e), 0);
	KUNIT_ASSERT_EQ(test, mv_find(&l, c->gone + 1, &e), 0);
	KUNIT_EXPECT_EQ(test, e.name_len, strlen(c->to) - 3);
	for (i = 0; i < e.name_len; i++)
		KUNIT_EXPECT_EQ(test, refs_le16(e.name + 2 * i),
				(u8)c->to[3 + i]);
	for (i = 0; i < ARRAY_SIZE(dirs); i++)
		if (!mv_find(&l, dirs[i], &e))
			mv_table(test, &l, e.dir_id, r);
	mv_close(&l);
	refs_dev_put(view);
	ws_free(s);
	free(s);
}

/*
 * The rows are those of a delete of the target by its own name and a rename,
 * and the folder shows the name as given
 */
static void wmvdir_over(struct kunit *test)
{
	u32 i, k;

	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		struct refs_dev *base = mv_mkvol(test, v);

		for (k = 0; k < ARRAY_SIZE(ov_cases); k++) {
			struct mv_rows r[2] = {};

			if (!ov_applies(v, &ov_cases[k]))
				continue;
			ov_rows(test, base, &ov_cases[k], false, &r[0]);
			ov_rows(test, base, &ov_cases[k], true, &r[1]);
			KUNIT_EXPECT_GT(test, r[0].n, 10);
			if (mv_differs(&r[0], &r[1]) >= 0)
				printf("        # %s/%u, %s to %s: byte %ld\n",
				       v->ver, v->cs, ov_cases[k].from,
				       ov_cases[k].to, mv_differs(&r[0], &r[1]));
			KUNIT_EXPECT_EQ(test, mv_differs(&r[0], &r[1]), -1);
			free(r[0].buf);
			free(r[1].buf);
		}
		refs_dev_put(base);
	}
	refs_wver_test_old = false;
}

/*
 * Is @dev whole, and is it before (0) or after (1) the rename of @c? Before:
 * the source and the target as it was spelled; after: only the new spelling,
 * and it is the source
 */
static int ov_side(struct kunit *test, struct refs_dev *dev,
		   const struct ov_case *c, const char *what, u32 n)
{
	struct refs_entry src, t;
	struct mv_look l;
	bool from, there, old = false, new = false;
	u64 size = 0;

	mv_good(test, dev, what, n);
	KUNIT_ASSERT_TRUE(test, mv_open(&l, dev));
	from = !mv_find(&l, c->from + 1, &src);
	there = !mv_find(&l, c->gone + 1, &t);
	if (there) {
		old = refs_le16(t.name) == (u8)c->gone[3];
		new = refs_le16(t.name) == (u8)c->to[3];
		size = t.rec.size;
	}
	mv_close(&l);
	if (from && old)
		return 0;
	if (!from && new && (c->folder || size == (!strcmp(c->from, "/a/near") ?
						  100 : !strcmp(c->from, "/a/lone") ?
						  7000 : 9000)))
		return 1;
	KUNIT_EXPECT_EQ_MSG(test, from, there, "%s %u: neither old nor new", what,
			    n);
	KUNIT_EXPECT_TRUE(test, false);
	return -1;
}

static int ov_side_now(struct kunit *test, struct ws *s, const struct ov_case *c,
		       const char *what)
{
	struct refs_dev *view = NULL;
	int ret;

	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	ret = ov_side(test, view, c, what, 0);
	refs_dev_put(view);
	return ret;
}

/* A cut after every write: the old folder or the new one, whole */
static void ov_cuts(struct kunit *test, struct refs_dev *base,
		    const struct mv_vol *v, const struct ov_case *c)
{
	struct ws *s = calloc(1, sizeof(*s));
	u32 j, from, to, loss, sides[2] = {};

	KUNIT_ASSERT_NOT_NULL(test, s);
	ov_stock(test, s, base, c);
	from = refs_wdev_nevents(s->rec);
	MV_OK(20, RENAME, c->from, c->to, 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	to = refs_wdev_nevents(s->rec);
	for (j = from; j <= to; j++)
		for (loss = WS_LOSS_NONE; loss <= WS_LOSS_TEAR; loss++) {
			struct refs_dev *cut = NULL;
			int side;

			KUNIT_ASSERT_EQ(test, ws_cut(s->rec, base, j, j + 1, loss,
						     512, &cut), 0);
			side = ov_side(test, cut, c, v->ver, j);
			if (j == from)
				KUNIT_EXPECT_EQ(test, side, 0);
			if (j == to)
				KUNIT_EXPECT_EQ(test, side, 1);
			if (side >= 0)
				sides[side]++;
			refs_dev_put(cut);
		}
	KUNIT_EXPECT_GT(test, sides[0], 0);
	KUNIT_EXPECT_GT(test, sides[1], 0);
	ws_free(s);
	free(s);
}

/* No memory, or no cluster, at the n-th place of the rename */
static void ov_fails(struct kunit *test, struct refs_dev *base,
		     const struct mv_vol *v, const struct ov_case *c, bool dry)
{
	struct ws *s = calloc(1, sizeof(*s));
	int ret = -ENOMEM;
	u32 n;

	KUNIT_ASSERT_NOT_NULL(test, s);
	for (n = 0; ret; n += dry ? 1 : 1 + n / 4) {
		u64 was;

		ov_stock(test, s, base, c);
		if (dry) {
			MV_OK(19, SETTIME, "/a/dir", NULL, 0);
			mv_al = s->w.tx->al;
			mv_dry = *mv_al;
			mv_dry.take = mv_take;
			s->w.tx->al = &mv_dry;
			mv_left = n;
		}
		was = ws_fingerprint(s);
		if (!dry)
			refs_user_fail_alloc_after((int)n);
		ret = mv_do(s, 20, WS_RENAME, c->from, c->to, 0);
		refs_user_fail_alloc_after(-1);
		if (ret && !s->w.poisoned)
			KUNIT_EXPECT_EQ(test, ws_fingerprint(s), was);
		if (!dry && !s->w.poisoned)
			KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
		else if (!ret)
			ret = ws_commit(s);
		KUNIT_EXPECT_EQ(test, ov_side_now(test, s, c, v->ver), !ret);
		ws_free(s);
		KUNIT_ASSERT_TRUE(test, n < 5000);
	}
	KUNIT_EXPECT_GT(test, n, 3);
	free(s);
}

static void wmvdir_over_fails(struct kunit *test)
{
	u32 i, k;

	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(mv_vols); i++) {
		const struct mv_vol *v = &mv_vols[i];
		struct refs_dev *base;

		if (again_64k(v))
			continue;
		base = mv_mkvol(test, v);
		for (k = 0; k < ARRAY_SIZE(ov_cases); k++) {
			if (!ov_applies(v, &ov_cases[k]))
				continue;
			ov_cuts(test, base, v, &ov_cases[k]);
			ov_fails(test, base, v, &ov_cases[k], false);
			ov_fails(test, base, v, &ov_cases[k], true);
		}
		refs_dev_put(base);
	}
	refs_wver_test_old = false;
}

static struct kunit_case refs_wmvdir_steps_cases[] = {
	KUNIT_CASE(wmvdir_rows),
	KUNIT_CASE(wmvdir_cases),
	KUNIT_CASE(wmvdir_turn),
	KUNIT_CASE(wmvdir_cuts),
	KUNIT_CASE(wmvdir_fails),
	KUNIT_CASE(wmvdir_dry),
	KUNIT_CASE(wmvdir_full),
	KUNIT_CASE(wmvdir_over),
	KUNIT_CASE(wmvdir_over_fails),
	{}
};

static struct kunit_suite refs_wmvdir_steps_suite = {
	.name = "refs_wmvdir_steps",
	.test_cases = refs_wmvdir_steps_cases,
};

kunit_test_suite(refs_wmvdir_steps_suite);
