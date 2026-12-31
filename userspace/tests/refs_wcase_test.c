// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wcase_test.c - the writer and names that differ only in case
 * (F-BTREE-061, F-NS-028, F-V1X-057): on a volume of mkfs.refs' test build
 * of every on-disk form (3.1, 3.4, 3.7, 3.14) a folder gets n000B to n299B
 * and then n000c to n299c. The splits of the first set leave separators
 * such as n045C, which equal a name of the second set except for case and
 * have it to their right. Every name must then be found, refused as a new
 * name, renamed and deleted in every case, in the open transaction and
 * after its commit. Invented names only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_user.h"
#include "refs_wdirrow.h"
#include "refs_wns.h"
#include "refs_wobj.h"
#include "refs_wstep.h"
#include "refs_wtree.h"
#include "refs_wver.h"

#define NNUM	300

/* A new sparse volume, unlinked at once: the device keeps it open */
static struct refs_dev *mkvol(struct kunit *test, const char *ver)
{
	/* 3.1 is only made at some sizes, this is one */
	static const char *const args[] = {
		"mkfs.refs", "-V", NULL, "-c", "4096", "--size", "2080374784",
		"--seed", "11", "--time", "133000000000000000", "-q", NULL };
	const int n = ARRAY_SIZE(args);
	const char *argv[ARRAY_SIZE(args) + 1] = {};
	char path[512], err[512] = "";
	struct refs_mkfs_layout l;
	struct refs_mkfs_target t;
	struct refs_mkfs_opts o;
	struct refs_mkfs_in in;
	struct refs_dev *dev = NULL;
	int fd, ret;

	snprintf(path, sizeof(path), "%s/wcase-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	memcpy(argv, args, sizeof(args));
	argv[2] = ver;
	argv[n - 1] = path;
	refs_mkfs_testvals_enable();
	ret = refs_mkfs_opts_parse(n, (char *const *)argv, &o, err, sizeof(err));
	if (!ret)
		ret = refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err));
	KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s: %s", ver, err);
	KUNIT_ASSERT_EQ(test, ret, 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	ret = refs_mkfs_build(&o, &t, &l, err, sizeof(err));
	refs_mkfs_layout_free(&l);
	if (!ret)
		ret = refs_filedev_open(path, &dev);
	unlink(path);
	KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s: %s", ver, err);
	KUNIT_ASSERT_EQ(test, ret, 0);
	return dev;
}

static u16 u16of(const char *s, u8 *out)
{
	u16 n;

	for (n = 0; s[n]; n++)
		refs_put_le16(out + 2 * n, (u8)s[n]);
	return n;
}

static int run(struct ws *s, enum ws_kind kind, const char *path,
	       const char *dst)
{
	struct ws_op op = { .kind = kind, .path = path, .dst = dst,
			    .seed = "1", .via = -1 };

	return ws_do(s, &op);
}

/* One name by the reader (@wr: by the writer's own view) against @want */
static bool finds(struct ws *s, bool wr, u64 dir, const char *ask,
		  const char *want)
{
	u8 n16[64], stored[2 * REFS_NS_NAME_MAX], w16[64];
	u16 n = u16of(ask, n16), wn = want ? u16of(want, w16) : 0;
	struct refs_wns_ctx c;
	struct refs_entry e;
	bool changed;
	int ret;

	refs_wsess_ctx(&s->w, &c);
	ret = wr ? refs_wns_lookup(s->w.tx, &c, dir, n16, n, &e, stored,
				   &changed) :
		   refs_ns_lookup(s->w.ns, dir, n16, n, &e, stored);
	if (!want)
		return ret == -ENOENT;
	return !ret && !e.rec_err && e.name_len == wn &&
	       !memcmp(e.name, w16, 2U * wn);
}

/* A new file by the core alone, without the lookup before it */
static int core_create(struct ws *s, u64 dir, const char *name)
{
	struct refs_wns_new nw = {};
	struct refs_wns_ctx c;
	u8 n16[64];
	u16 n = u16of(name, n16);

	refs_wsess_ctx(&s->w, &c);
	return refs_wns_create(s->w.tx, &c, dir, n16, n, s->now, &nw);
}

/* The names of a folder: how many, and pairs equal without case */
struct names {
	char low[2 * NNUM + 16][16];
	u32 n;
};

static int keep_name(void *ctx, const struct refs_entry *e)
{
	struct names *l = ctx;
	u32 i;

	if (l->n == ARRAY_SIZE(l->low) || e->name_len > 15)
		return -E2BIG;
	for (i = 0; i < e->name_len; i++)
		l->low[l->n][i] = (char)(refs_le16(e->name + 2 * i) | 0x20);
	l->low[l->n++][i] = 0;
	return 0;
}

static int by_text(const void *a, const void *b)
{
	return strcmp(a, b);
}

static u32 doubles(struct ws *s, u64 dir, u32 *count)
{
	struct names *l = calloc(1, sizeof(*l));
	u32 i, d = 0;

	*count = 0;
	if (!l || refs_ns_list(s->w.ns, dir, 0, keep_name, l)) {
		free(l);
		return ~0U;
	}
	qsort(l->low, l->n, sizeof(l->low[0]), by_text);
	for (i = 1; i < l->n; i++)
		d += !strcmp(l->low[i - 1], l->low[i]);
	*count = l->n;
	free(l);
	return d;
}

static int one_row(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

/* Names of the second set behind a separator that equals them */
static u32 behind_equal(struct ws *s, u64 dir)
{
	u8 vkey = refs_wver_key(&s->w.vol->vbr);
	struct refs_tree t = {};
	struct refs_object o;
	u32 i, n = 0;

	if (refs_obj_lookup(s->w.vol, dir, &o))
		return 0;
	t.pc = &s->w.vol->pc;
	t.cmap = &s->w.vol->cmap;
	t.root = &o.root;
	t.table_id = dir;
	t.cmp = refs_ns_cmp_of(vkey, false);
	t.cmp_ctx = s->w.ns->upcase;
	for (i = 0; i < NNUM; i++) {
		struct refs_tree_info ti = {};
		u8 key[REFS_WDIR_NAME_KEY_MAX];
		char nm[16];
		u8 n16[32];
		u32 rows = 0;
		u16 kl;

		snprintf(nm, sizeof(nm), "n%03uC", i);
		if (refs_wdir_name_key(REFS_WDIR_SUB_RECORD, n16, u16of(nm, n16),
				       key, &kl) ||
		    refs_tree_lookup_range(&t, refs_ns_cmp_of(vkey, true), key,
					   kl, one_row, &rows, &ti))
			continue;
		n += ti.pages > ti.root_level + 1U;
	}
	return n;
}

/* @bad counts the names a check went wrong for: one line per check */
static void expect_none(struct kunit *test, const char *ver, u32 *bad,
			const char *what)
{
	KUNIT_EXPECT_EQ_MSG(test, *bad, 0, "%s: %s", ver, what);
	*bad = 0;
}

/* Every name in four spellings, by the reader or the writer's view */
static void all_found(struct kunit *test, struct ws *s, const char *ver,
		      bool wr, u64 dir)
{
	u32 i, k, bad = 0, miss = 0;

	for (i = 0; i < NNUM; i++) {
		char ask[16], want[16];

		for (k = 0; k < 8; k++) {
			snprintf(ask, sizeof(ask), "%c%03u%c", k & 4 ? 'N' : 'n',
				 i, "BbCc"[k & 3]);
			snprintf(want, sizeof(want), "n%03u%c", i,
				 k & 2 ? 'c' : 'B');
			bad += !finds(s, wr, dir, ask, want);
		}
		snprintf(ask, sizeof(ask), "N%03uD", i);
		miss += !finds(s, wr, dir, ask, NULL);
		snprintf(ask, sizeof(ask), "n%03u", i);
		miss += !finds(s, wr, dir, ask, NULL);
	}
	expect_none(test, ver, &bad, wr ? "names not found by the writer" :
					  "names not found by the reader");
	expect_none(test, ver, &miss,
		    wr ? "missing names not -ENOENT by the writer" :
			 "missing names not -ENOENT by the reader");
}

/* New names that exist in another case: refused, by every way in */
static void none_twice(struct kunit *test, struct ws *s, const char *ver,
		       u64 dir, bool links)
{
	u32 i, bad = 0;
	char p[32];

	for (i = 0; i < NNUM; i++) {
		snprintf(p, sizeof(p), "n%03u%c", i, i & 1 ? 'C' : 'b');
		bad += core_create(s, dir, p) != -EEXIST;
		snprintf(p, sizeof(p), "/d/N%03u%c", i, i & 1 ? 'c' : 'B');
		bad += run(s, WS_CREATE, p, NULL) != -EEXIST;
		snprintf(p, sizeof(p), "/d/N%03u%c", i, i & 1 ? 'b' : 'C');
		bad += run(s, WS_MKDIR, p, NULL) != -EEXIST;
		if (links && i % 10 == 5)
			bad += run(s, WS_LINK, "/src", p) != -EEXIST;
	}
	expect_none(test, ver, &bad, "names made twice");
}

/* A session on a new volume with the folder /d and the file /src */
static struct ws *session(struct kunit *test, const char *ver, u64 *dir)
{
	struct ws *s = kunit_kzalloc(test, sizeof(*s), GFP_KERNEL);
	u8 stored[2 * REFS_NS_NAME_MAX], n16[64];
	struct refs_dev *dev = mkvol(test, ver);
	struct refs_entry e;
	char msg[256] = "";
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, s);
	ret = ws_start(s, dev, 0, msg, sizeof(msg));
	s->ctx = dev;	/* no commit hook here: the volume to let go */
	KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s: %s", ver, msg);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, run(s, WS_MKDIR, "/d", NULL), 0);
	KUNIT_ASSERT_EQ(test, run(s, WS_CREATE, "/src", NULL), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_lookup(s->w.ns, REFS_NS_ROOT, n16,
					     u16of("d", n16), &e, stored), 0);
	*dir = e.dir_id;
	return s;
}

static void session_free(struct ws *s)
{
	struct refs_dev *dev = s->ctx;

	ws_free(s);
	refs_dev_put(dev);
}

/* The end of a session, and the strict checker on what it left */
static void check_end(struct kunit *test, struct ws *s, const char *ver)
{
	struct ws_check ck = {};

	KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
	KUNIT_EXPECT_EQ(test, ws_check_dev(s->ov, NULL, true, &ck), 0);
	KUNIT_EXPECT_TRUE(test, ck.strict_run);
	KUNIT_EXPECT_EQ_MSG(test, ck.errors, 0, "%s: %s", ver, ck.first);
	KUNIT_EXPECT_EQ_MSG(test, ck.read_errors, 0, "%s: %s", ver, ck.first);
	session_free(s);
}

/* A name made in the open transaction exists in every case */
static void wcase_open_tx(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.4", "3.7", "3.14" };
	u32 i, count;
	u64 dir;

	for (i = 0; i < ARRAY_SIZE(vers); i++) {
		struct ws *s = session(test, vers[i], &dir);

		KUNIT_EXPECT_EQ(test, run(s, WS_CREATE, "/d/Abc", NULL), 0);
		KUNIT_EXPECT_TRUE(test, finds(s, true, dir, "aBC", "Abc"));
		KUNIT_EXPECT_EQ(test, core_create(s, dir, "aBC"), -EEXIST);
		KUNIT_EXPECT_EQ(test, run(s, WS_CREATE, "/d/abc", NULL), -EEXIST);
		KUNIT_EXPECT_EQ(test, run(s, WS_MKDIR, "/d/ABC", NULL), -EEXIST);
		KUNIT_EXPECT_EQ(test, run(s, WS_DELETE, "/d/ABc", NULL), 0);
		KUNIT_EXPECT_TRUE(test, finds(s, true, dir, "Abc", NULL));
		KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
		KUNIT_EXPECT_EQ(test, doubles(s, dir, &count), 0);
		KUNIT_EXPECT_EQ(test, count, 0);
		check_end(test, s, vers[i]);
	}
}

static void wcase_one(struct kunit *test, const char *ver, bool links)
{
	u32 i, k, bad = 0, count;
	char p[32], q[32];
	u64 dir;
	struct ws *s = session(test, ver, &dir);

	for (k = 0; k < 2; k++)
		for (i = 0; i < NNUM; i++) {
			snprintf(p, sizeof(p), "/d/n%03u%c", i, k ? 'c' : 'B');
			bad += run(s, WS_CREATE, p, NULL) != 0;
			if (i % 50 == 49)
				bad += ws_commit(s) != 0;
		}
	expect_none(test, ver, &bad, "names not created");
	/* else the rest of this test proves nothing */
	KUNIT_EXPECT_GT(test, behind_equal(s, dir), 0);

	all_found(test, s, ver, false, dir);
	none_twice(test, s, ver, dir, links);
	/* the same with the folder's pages changed and not written */
	for (i = 0; i < NNUM; i += 7) {
		snprintf(p, sizeof(p), "/d/n%03uz", i);
		bad += run(s, WS_CREATE, p, NULL) != 0;
	}
	expect_none(test, ver, &bad, "names not created in between");
	all_found(test, s, ver, true, dir);
	none_twice(test, s, ver, dir, links);
	for (i = 0; i < NNUM; i += 7) {
		snprintf(p, sizeof(p), "/d/N%03uZ", i);
		bad += run(s, WS_DELETE, p, NULL) != 0;
	}
	expect_none(test, ver, &bad, "names not deleted in the open transaction");
	KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
	KUNIT_EXPECT_EQ_MSG(test, doubles(s, dir, &count), 0, "%s", ver);
	KUNIT_EXPECT_EQ_MSG(test, count, 2 * NNUM, "%s", ver);

	/* rename and delete by another case, and over a name in another case */
	for (i = 0; i < NNUM; i++) {
		snprintf(p, sizeof(p), "/d/N%03uC", i);
		switch (i % 3) {
		case 0:
			snprintf(q, sizeof(q), "/d/x%03u", i);
			bad += run(s, WS_RENAME, p, q) != 0;
			break;
		case 1:
			bad += run(s, WS_DELETE, p, NULL) != 0;
			break;
		default:
			snprintf(q, sizeof(q), "/d/n%03ub", i);
			/* refused, as ever: no name goes over another's case */
			bad += run(s, WS_RENAME, q, p) != -EOPNOTSUPP;
			snprintf(p, sizeof(p), "/d/n%03uc", i);
			bad += run(s, WS_RENAME, q, p) != 0;
		}
		if (i % 60 == 59)
			bad += ws_commit(s) != 0;
	}
	expect_none(test, ver, &bad, "renames and deletes by another case");
	KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
	KUNIT_EXPECT_EQ_MSG(test, doubles(s, dir, &count), 0, "%s", ver);
	KUNIT_EXPECT_EQ_MSG(test, count, 4 * NNUM / 3, "%s", ver);
	for (i = 0; i < NNUM; i++) {
		snprintf(q, sizeof(q), "X%03u", i);
		snprintf(p, sizeof(p), "x%03u", i);
		bad += !finds(s, false, dir, q, i % 3 ? NULL : p);
		snprintf(p, sizeof(p), "n%03uB", i);
		snprintf(q, sizeof(q), "N%03ub", i);
		bad += !finds(s, false, dir, q, i % 3 == 2 ? NULL : p);
		snprintf(q, sizeof(q), "n%03uC", i);
		bad += !finds(s, false, dir, q, NULL) != (i % 3 == 2);
	}
	expect_none(test, ver, &bad, "names after the renames");

	check_end(test, s, ver);
}

static void wcase_names(struct kunit *test)
{
	wcase_one(test, "3.1", false);
	wcase_one(test, "3.4", false);
	wcase_one(test, "3.7", true);
	wcase_one(test, "3.14", true);
}

/* The row of @from of folder @dir once more, under the name @to */
static int copy_row(struct ws *s, u64 dir, const char *from, const char *to)
{
	struct edit {
		struct refs_wtx_tbl tbl;
		struct refs_pageref root;
		struct refs_tree t;
		struct refs_wtree wt;
		struct refs_wtree_tx ctx;
	} *ed = calloc(1, sizeof(*ed));
	u8 key[REFS_WDIR_NAME_KEY_MAX], n16[64], stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	struct refs_object o;
	const struct refs_wpolicy *pol;
	struct refs_recval rv = {};
	u16 kl;
	int ret = ed ? 0 : -ENOMEM;

	if (!ret)
		ret = refs_ns_lookup(s->w.ns, dir, n16, u16of(from, n16), &e,
				     stored);
	if (!ret)
		ret = refs_ns_record(s->w.ns, &e, &rv);
	if (!ret)
		ret = refs_obj_lookup(s->w.vol, dir, &o);
	if (!ret)
		ret = refs_wpolicy_get(refs_wver_key(&s->w.vol->vbr), &pol);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, n16,
					 u16of(to, n16), key, &kl);
	if (!ret) {
		ed->root = o.root;
		ed->tbl = (struct refs_wtx_tbl){
			.table_id = dir, .schema = REFS_SCHEMA_DIRECTORY,
			.cmp = refs_ns_key_cmp, .cmp_ctx = s->w.ns->upcase };
		ret = refs_wobj_tree_open(s->w.tx, &ed->tbl, s->w.tx->cmap,
					  &ed->root, pol, &ed->t, &ed->wt,
					  &ed->ctx, s->w.ns->upcase);
	}
	if (!ret) {
		ret = refs_wtree_insert(&ed->wt, key, kl, rv.val, rv.len, 0);
		if (!ret)
			ret = refs_wtree_store_obj(&ed->wt, dir);
		refs_wtree_close(&ed->wt);
	}
	refs_recval_free(&rv);
	free(ed);
	return ret;
}

/*
 * Two names equal without case, as a folder that was case-sensitive before
 * can hold them: each is reached by its exact name; any other spelling is
 * no name to look up, but one that exists for whoever wants to make it
 */
static void wcase_ambiguous(struct kunit *test)
{
	u8 a[64], b[64];
	struct refs_wns_ctx c;
	struct refs_wids *ids;
	u64 dir, id;
	u16 al, bl;
	struct ws *s = session(test, "3.14", &dir);

	KUNIT_ASSERT_EQ(test, run(s, WS_CREATE, "/d/two", NULL), 0);
	KUNIT_ASSERT_EQ(test, run(s, WS_CREATE, "/d/one", NULL), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, copy_row(s, dir, "two", "TWO"), 0);

	KUNIT_EXPECT_TRUE(test, finds(s, true, dir, "two", "two"));
	KUNIT_EXPECT_TRUE(test, finds(s, true, dir, "TWO", "TWO"));
	KUNIT_EXPECT_TRUE(test, finds(s, true, dir, "Two", NULL));
	KUNIT_EXPECT_TRUE(test, finds(s, true, dir, "ONE", "one"));
	KUNIT_EXPECT_EQ(test, core_create(s, dir, "Two"), -EEXIST);
	KUNIT_EXPECT_EQ(test, core_create(s, dir, "TWO"), -EEXIST);
	refs_wsess_ctx(&s->w, &c);
	ids = &s->w.ids;
	al = u16of("Two", a);
	KUNIT_EXPECT_EQ(test, refs_wns_mkdir(s->w.tx, &c, ids, dir, a, al,
					     s->now, &id), -EEXIST);
	bl = u16of("one", b);
	KUNIT_EXPECT_EQ(test, refs_wns_rename(s->w.tx, &c, dir, b, bl, a, al,
					      s->now), -EEXIST);
	KUNIT_EXPECT_EQ(test, refs_wns_rename(s->w.tx, &c, dir, a, al, b, bl,
					      s->now), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_wns_unlink(s->w.tx, &c, dir, a, al, s->now),
			-ENOENT);
	KUNIT_EXPECT_EQ(test, refs_wns_link(s->w.tx, &c, dir, a, al, dir, b, bl,
					    s->now), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_wns_link(s->w.tx, &c, dir, b, bl, dir, a, al,
					    s->now), -EEXIST);
	session_free(s);
}

static struct kunit_case refs_wcase_test_cases[] = {
	KUNIT_CASE(wcase_open_tx),
	KUNIT_CASE(wcase_names),
	KUNIT_CASE(wcase_ambiguous),
	{}
};

static struct kunit_suite refs_wcase_test_suite = {
	.name = "refs_wcase",
	.test_cases = refs_wcase_test_cases,
};

kunit_test_suite(refs_wcase_test_suite);
