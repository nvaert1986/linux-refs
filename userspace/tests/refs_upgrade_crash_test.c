// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_crash_test.c - power cuts during refs-upgrade (spec 043
 * T038, T039; spec 030 block G, spec 029 part F): each step on volumes of
 * mkfs.refs' test build runs on the recording device (refs_wdev); then the
 * stream is cut at every event (every prefix), every flush interval gets
 * 16 seeded subsets of its writes (a disk cache that loses some), and
 * writes are torn at 512-byte boundaries. Every image must be one of the
 * states of FR-022, read with the source's files and directories, pass the
 * strict checker (the S-UPG warnings of a half-done state aside), and a
 * second run must end as the upgraded volume, byte for byte the
 * uninterrupted run's result. The steps write everything F-WR-126 gives:
 * table 0x21 and the container table (U1, U2), row 0x520 and the object
 * table roots, the new log after the VBR (U2, U3, U13); at 4 and 64 KiB.
 * U13 (G-10) runs on U1's uninterrupted result.
 *
 * The images are copy-on-write overlays over the source file (no copy of
 * the 2 GiB image per cut). Torn writes: every write at every 512-byte
 * boundary. A torn checkpoint slot makes the second run write the pair
 * again first, so that result is compared without its clocks (FR-029).
 * Userspace only; invented data.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_mkfs.h"
#include "refs_upgrade.h"
#include "refs_user.h"
#include "refs_wdev.h"

#define SIZE_2G		(2048ULL << 20)
#define SECTOR		512
#define SUBSETS		16

/* ---- a writable copy-on-write overlay over a read-only base ---- */

struct wov_patch {
	struct wov_patch *next;
	u64 off;
	size_t len;
	u8 data[];
};

struct wov {
	struct refs_dev dev;
	struct refs_dev *base;	/* not owned */
	struct wov_patch *head;
	struct wov_patch *tail;
};

static int wov_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct wov *w = (struct wov *)dev;
	struct wov_patch *p;
	u64 end = off + len;
	int ret;

	ret = refs_dev_read(w->base, off, buf, len);
	if (ret)
		return ret;
	for (p = w->head; p; p = p->next) {
		u64 from = p->off > off ? p->off : off;
		u64 to = p->off + p->len < end ? p->off + p->len : end;

		if (from < to)
			memcpy((u8 *)buf + (from - off), p->data + (from - p->off),
			       to - from);
	}
	return 0;
}

static int wov_write(struct refs_dev *dev, u64 off, const void *buf, size_t len)
{
	struct wov *w = (struct wov *)dev;
	struct wov_patch *p = malloc(sizeof(*p) + len);

	if (!p)
		return -ENOMEM;
	p->next = NULL;
	p->off = off;
	p->len = len;
	memcpy(p->data, buf, len);
	if (w->tail)
		w->tail->next = p;
	else
		w->head = p;
	w->tail = p;
	return 0;
}

static int wov_flush(struct refs_dev *dev)
{
	return 0;
}

static void wov_release(struct refs_dev *dev)
{
	struct wov *w = (struct wov *)dev;
	struct wov_patch *p, *n;

	for (p = w->head; p; p = n) {
		n = p->next;
		free(p);
	}
	free(w);
}

static const struct refs_dev_ops wov_ops = {
	.read = wov_read,
	.write = wov_write,
	.flush = wov_flush,
	.release = wov_release,
};

static struct wov *wov_new(struct refs_dev *base)
{
	struct wov *w = calloc(1, sizeof(*w));

	if (!w)
		return NULL;
	w->dev.ops = &wov_ops;
	w->dev.size = base->size;
	w->dev.writable = true;
	w->base = base;
	return w;
}

/* ---- the cut images ---- */

static u32 next_rand(u32 *s)
{
	u32 x = *s ? *s : 0x9E3779B9U;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*s = x;
	return x;
}

/*
 * The first @n events onto a new overlay. With @seed, every write after the
 * last flush among them is applied or lost by a seeded coin; with @torn,
 * event @n is applied with its first @torn bytes only
 */
static struct wov *cut(struct refs_dev *base, const struct refs_wdev *rec,
		       u32 n, u32 seed, size_t torn)
{
	struct wov *w = wov_new(base);
	u32 i, last = 0, s = seed;

	if (!w)
		return NULL;
	for (i = 0; i < n; i++)
		if (refs_wdev_event(rec, i)->kind == REFS_WEV_FLUSH)
			last = i + 1;
	for (i = 0; i < n; i++) {
		const struct refs_wev *e = refs_wdev_event(rec, i);

		if (e->kind != REFS_WEV_WRITE)
			continue;
		if (seed && i >= last && (next_rand(&s) & 1))
			continue;
		wov_write(&w->dev, e->off, refs_wdev_data(rec, e), e->len);
	}
	if (torn) {
		const struct refs_wev *e = refs_wdev_event(rec, n);

		wov_write(&w->dev, e->off, refs_wdev_data(rec, e), torn);
	}
	return w;
}

/* Do two overlays read the same over every place either one wrote */
static bool same_result(struct wov *a, struct wov *b)
{
	struct wov *x[2] = { a, b };
	struct wov_patch *p;
	u8 *ba = NULL, *bb = NULL;
	bool same = true;
	int k;

	for (k = 0; k < 2 && same; k++)
		for (p = x[k]->head; p && same; p = p->next) {
			ba = realloc(ba, p->len);
			bb = realloc(bb, p->len);
			if (!ba || !bb ||
			    refs_dev_read(&a->dev, p->off, ba, p->len) ||
			    refs_dev_read(&b->dev, p->off, bb, p->len) ||
			    memcmp(ba, bb, p->len))
				same = false;
		}
	free(ba);
	free(bb);
	return same;
}

struct crash {
	struct kunit *test;
	struct refs_dev *base;
	struct refs_wdev *rec;
	struct wov *ref;
	u8 to;
	u64 counts;
	u32 images;
	u32 failed;
	const char *name;
};

static u64 counts_of(struct refs_dev *dev, u32 *errors)
{
	struct refs_strict_report sr;
	u64 n;

	if (refs_upg_final_check(dev, &sr)) {
		*errors = 1000;
		return 0;
	}
	*errors = sr.errors;
	n = sr.files * 1000003ULL + sr.dirs * 1009ULL + sr.names;
	refs_strict_free(&sr);
	return n;
}

static int upgrade(struct refs_dev *dev, u8 to, enum refs_upg_state *st)
{
	/* a fixed time: row 0x520's +0xA0 (spec 048) is the same in every run */
	struct refs_upg_opts o = { .to = to, .yes = true, .target = "img",
				   .have_time = true,
				   .filetime = 133000000000000000ULL };
	struct refs_upg_run r = { .dev = dev, .opts = &o };
	struct refs_upg_class c;
	char err[4096], *out = calloc(1, 16384);
	int ret;

	ret = refs_upg_plan(dev, &o, false, &c, out, 16384, err, sizeof(err));
	free(out);
	if (ret)
		printf("        # plan: %s\n", err);
	*st = c.state;
	if (ret || c.state == REFS_UPG_TARGET)
		return ret;
	ret = refs_upg_apply(&r, &c, err, sizeof(err));
	*st = r.state_after;
	if (ret)
		printf("        # the run: %s\n", err);
	return ret;
}

/* One cut image: state, reader, checker, second run, the same result */
static void check_image(struct crash *c, struct wov *w, const char *what,
			u32 n, u32 arg)
{
	struct refs_upg_class cl;
	enum refs_upg_state st;
	u32 errors = 0;
	u64 counts;
	bool ok = true, pair;

	c->images++;
	if (refs_upg_classify(&w->dev, c->to, &cl) || cl.state == REFS_UPG_OTHER)
		ok = false;
	counts = counts_of(&w->dev, &errors);
	if (errors || counts != c->counts)
		ok = false;
	pair = cl.ck[0].valid && cl.ck[1].valid;
	if (ok && (upgrade(&w->dev, c->to, &st) || st != REFS_UPG_TARGET))
		ok = false;
	/*
	 * byte for byte the uninterrupted result, unless a checkpoint slot was
	 * torn: the second run then writes the pair again first, so the clocks
	 * differ (FR-029 allows clocks)
	 */
	if (ok && pair && !same_result(w, c->ref))
		ok = false;
	if (ok && !pair && counts_of(&w->dev, &errors) != c->counts)
		ok = false;
	if (!ok) {
		if (c->failed++ < 5)
			printf("        # %s: %s %u/%u: state %s (%s), %u errors\n",
			       c->name, what, n, arg, refs_upg_state_name(cl.state),
			       cl.text, errors);
	}
	wov_release(&w->dev);
}

static void tear_points(size_t len, size_t *pt, u32 max, u32 *np)
{
	size_t b;

	*np = 0;
	for (b = SECTOR; b < len && *np < max; b += SECTOR)
		pt[(*np)++] = b;
}

/*
 * @pre: a step run first, uninterrupted, on the fresh volume (U1 for U13's
 * source: a 3.4 volume upgraded to 3.7 with VBR flags 0x06, G-10); 0: none
 */
static void crash_chain(struct kunit *test, const char *ver, u8 pre, u8 to,
			const char *sector, const char *cs, const char *name)
{
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	struct crash c = { .test = test, .to = to, .name = name };
	enum refs_upg_state st;
	char path[256], err[512], z[32];
	const char *argv[20];
	struct wov *rw;
	u32 nev, k, s, np, i, errors;
	size_t pt[64];
	int fd, n = 0;

	snprintf(path, sizeof(path), "%s/upgcrash-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	snprintf(z, sizeof(z), "%llu", (unsigned long long)SIZE_2G);
	argv[n++] = "mkfs.refs";
	argv[n++] = "-V";
	argv[n++] = ver;
	argv[n++] = "--size";
	argv[n++] = z;
	argv[n++] = "--sector-size";
	argv[n++] = sector;
	argv[n++] = "-c";
	argv[n++] = cs;
	argv[n++] = "--seed";
	argv[n++] = "21";
	argv[n++] = "--time";
	argv[n++] = "133000000000000000";
	argv[n++] = "-q";
	argv[n++] = path;
	argv[n] = NULL;
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(n, (char *const *)argv, &o,
						   err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err)), 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&o, &t, &l, err, sizeof(err)), 0);
	refs_mkfs_layout_free(&l);
	if (pre) {
		KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &c.base), 0);
		KUNIT_ASSERT_EQ(test, upgrade(c.base, pre, &st), 0);
		KUNIT_ASSERT_EQ(test, st, REFS_UPG_TARGET);
		refs_dev_put(c.base);
	}

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &c.base), 0);
	c.counts = counts_of(c.base, &errors);
	KUNIT_ASSERT_EQ(test, errors, 0);
	/* the uninterrupted run, recorded */
	rw = wov_new(c.base);
	KUNIT_ASSERT_NOT_NULL(test, rw);
	KUNIT_ASSERT_EQ(test, refs_wdev_create(&rw->dev, &c.rec), 0);
	KUNIT_ASSERT_EQ(test, upgrade(&c.rec->dev, to, &st), 0);
	KUNIT_ASSERT_EQ(test, st, REFS_UPG_TARGET);
	c.ref = rw;
	nev = refs_wdev_nevents(c.rec);
	KUNIT_EXPECT_GT(test, nev, 6);
	KUNIT_EXPECT_EQ(test, counts_of(&rw->dev, &errors), c.counts);
	KUNIT_EXPECT_EQ(test, errors, 0);

	/* every prefix, the empty one and the whole run included */
	for (k = 0; k <= nev; k++)
		check_image(&c, cut(c.base, c.rec, k, 0, 0), "prefix", k, 0);
	/* the writes after the last flush, lost by a seeded coin */
	for (k = 0; k < nev; k++) {
		if (refs_wdev_event(c.rec, k)->kind != REFS_WEV_FLUSH)
			continue;
		for (s = 1; s <= SUBSETS; s++)
			check_image(&c, cut(c.base, c.rec, k, s, 0), "subset", k, s);
	}
	/* torn writes */
	for (k = 0; k < nev; k++) {
		const struct refs_wev *e = refs_wdev_event(c.rec, k);

		if (e->kind != REFS_WEV_WRITE)
			continue;
		tear_points(e->len, pt, ARRAY_SIZE(pt), &np);
		for (i = 0; i < np; i++)
			check_image(&c, cut(c.base, c.rec, k, 0, pt[i]), "torn",
				    k, (u32)pt[i]);
	}
	printf("        # %s: %u events, %u images, %u failed\n", name, nev,
	       c.images, c.failed);
	KUNIT_EXPECT_EQ(test, c.failed, 0);
	refs_wdev_free(c.rec);
	wov_release(&rw->dev);
	refs_dev_put(c.base);
	unlink(path);
}

static void crash_step(struct kunit *test, const char *ver, u8 to,
		       const char *sector, const char *cs, const char *name)
{
	crash_chain(test, ver, 0, to, sector, cs, name);
}

static void crash_u1(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.4", 7, "512", "4096", "U1");
	refs_upg_testvals_disable();
}

static void crash_u2(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.4", 14, "512", "4096", "U2");
	refs_upg_testvals_disable();
}

static void crash_u3(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.7", 14, "512", "4096", "U3");
	refs_upg_testvals_disable();
}

/* U1 and U2 on 4096-byte sectors: the VBR sector torn inside */
static void crash_4k(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.4", 7, "4096", "4096", "U1 4Kn");
	crash_step(test, "3.4", 14, "4096", "4096", "U2 4Kn");
	refs_upg_testvals_disable();
}

/* the three steps at 64 KiB clusters: every 4 KiB rule holds (G-7) */
static void crash_64k(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.4", 7, "512", "65536", "U1 64K");
	crash_step(test, "3.4", 14, "512", "65536", "U2 64K");
	crash_step(test, "3.7", 14, "512", "65536", "U3 64K");
	refs_upg_testvals_disable();
}

/*
 * Spec 048 T020: the steps from 3.1, 3.2 and 3.3 (with U-8 to U-10 since
 * F-WR-126 answered them: the container marks and table 0x21's summary in
 * the one commit). A cut must leave the source, a half-done state or the
 * result, read clean and finished by a second run.
 */
static void crash_old_u4_u6(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.1", 4, "512", "4096", "U4");
	crash_step(test, "3.2", 4, "512", "4096", "U5");
	crash_step(test, "3.3", 4, "512", "4096", "U6");
	refs_upg_testvals_disable();
}

static void crash_old_u7_u9(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.1", 7, "512", "4096", "U7");
	crash_step(test, "3.2", 7, "512", "4096", "U8");
	crash_step(test, "3.3", 7, "512", "4096", "U9");
	refs_upg_testvals_disable();
}

static void crash_old_u10_u12(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.1", 14, "512", "4096", "U10");
	crash_step(test, "3.2", 14, "512", "4096", "U11");
	crash_step(test, "3.3", 14, "512", "4096", "U12");
	refs_upg_testvals_disable();
}

/* the old sources on 4096-byte sectors (048 FR-006: F-WR-087) */
static void crash_old_4k(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_step(test, "3.1", 4, "4096", "4096", "U4 4Kn");
	crash_step(test, "3.1", 14, "4096", "4096", "U10 4Kn");
	crash_step(test, "3.3", 7, "4096", "4096", "U9 4Kn");
	refs_upg_testvals_disable();
}

/*
 * G-10: U13 on U1's result (3.7 with VBR flags 0x06), at 4 KiB on 512- and
 * 4096-byte sectors and at 64 KiB (U-11 is a fact: the row runs)
 */
static void crash_u13(struct kunit *test)
{
	refs_upg_testvals_enable();
	crash_chain(test, "3.4", 7, 14, "512", "4096", "U13");
	crash_chain(test, "3.4", 7, 14, "4096", "4096", "U13 4Kn");
	crash_chain(test, "3.4", 7, 14, "512", "65536", "U13 64K");
	refs_upg_testvals_disable();
}

static struct kunit_case refs_upgrade_crash_test_cases[] = {
	KUNIT_CASE_SLOW(crash_u1),
	KUNIT_CASE_SLOW(crash_u2),
	KUNIT_CASE_SLOW(crash_u3),
	KUNIT_CASE_SLOW(crash_4k),
	KUNIT_CASE_SLOW(crash_64k),
	KUNIT_CASE_SLOW(crash_old_u4_u6),
	KUNIT_CASE_SLOW(crash_old_u7_u9),
	KUNIT_CASE_SLOW(crash_old_u10_u12),
	KUNIT_CASE_SLOW(crash_old_4k),
	KUNIT_CASE_SLOW(crash_u13),
	{}
};

static struct kunit_suite refs_upgrade_crash_test_suite = {
	.name = "refs_upgrade_crash",
	.test_cases = refs_upgrade_crash_test_cases,
};

kunit_test_suite(refs_upgrade_crash_test_suite);
