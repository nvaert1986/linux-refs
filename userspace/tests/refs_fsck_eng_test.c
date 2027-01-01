// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_eng_test.c - the repair engine of fsck.refs (spec 058 FR-020 to
 * FR-023, FR-040): a right repair is kept and written, every wrong one is
 * dropped and writes nothing, and a cut at any write can be undone.
 * Userspace only; invented data.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/mman.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_wdev.h"
#include "refs_wname.h"
#include "refs_wns.h"
#include "refs_wpend.h"
#include "refs_wtx.h"
#include "tests/refs_build.h"
#include "tests/refs_fsck_vol.h"

#define LIMIT		(64ULL << 20)
#define ROW_FREE	0x10	/* F-WR-016 */
#define ROW_FLAGS	0x12
#define ROW_BITMAP	0x18
#define ROOT_FREE	(0x50 + 0x28 + 0x10)	/* F-BTREE-014, F-WR-018 */
#define T_FILE		133000000001000000ULL
enum { COUNT_BIT = 1U << REFS_CLS_COUNT };

static const char *const vers[] = { "3.4", "3.7", "3.14" };

/* ---- writes through the write core ---- */

struct nsop {
	const char *name;	/* made new when @attr is 0 */
	u32 attr;
};

static int ns_change(struct refs_ns *rns, struct refs_wtx *tx,
		     const struct refs_strict_report *map, void *ctx)
{
	const struct nsop *op = ctx;
	struct refs_wns_ctx ns = {};
	struct refs_wns_new nw;
	struct refs_wpend pend;
	u8 nm[64] = {};
	u16 units;

	for (units = 0; op->name[units]; units++)
		nm[2 * units] = op->name[units];
	refs_wpend_init(&pend);
	ns.upcase = rns->upcase;
	ns.pend = &pend;
	ns.vol = rns->vol;
	if (op->attr)
		return refs_wns_setattr(tx, &ns, REFS_NS_ROOT, nm, units,
					op->attr, T_FILE + 1);
	return refs_wns_create(tx, &ns, REFS_NS_ROOT, nm, units, T_FILE, &nw);
}

static int fix_ns(struct refs_dev *dev, void *ctx)
{
	return refs_fsck_commit(dev, NULL, NULL, ns_change, ctx);
}

static struct nsop mk_b = { "b.txt", 0 }, hide_a = { "a.txt", 0x2 };

/* ---- damage and repair of one count, in place ---- */

static bool mixed_row(const struct refs_row *row)
{
	u16 cnt;

	if (row->key_len < 16 || row->val_len <= ROW_BITMAP ||
	    refs_le16(row->val + ROW_FLAGS) != 1)
		return false;
	cnt = refs_le16(row->val + ROW_FREE);
	return cnt > 1 && cnt < refs_le64(row->key + 8) - 1;
}

struct bump {
	struct kunit *test;
	int by;			/* added to the count of a row */
	int sum;		/* added to the sum in the root */
	bool twice;		/* written back in two goes */
	int ret;		/* returned after the write */
};

static void bump(struct kunit *test, struct refs_dev *dev, int by, int sum)
{
	struct refs_fvol f = { .dev = dev };
	u32 len;
	u8 *pg, *val;

	fvol_reopen(test, &f);
	pg = fvol_root(test, &f, REFS_ROOT_ALLOC_MEDIUM);
	val = fvol_row(test, &f, REFS_ROOT_ALLOC_MEDIUM, pg, mixed_row, &len);
	refs_put_le16(val + ROW_FREE, refs_le16(val + ROW_FREE) + by);
	refs_put_le64(pg + ROOT_FREE, refs_le64(pg + ROOT_FREE) + sum);
	fvol_put_root(test, &f, REFS_ROOT_ALLOC_MEDIUM, pg, true);
	refs_volume_close(f.vol);
}

static int fix_count(struct refs_dev *dev, void *ctx)
{
	struct bump *b = ctx;

	if (b->twice) {
		bump(b->test, dev, b->by - 7, 0);
		bump(b->test, dev, 7, b->sum);
	} else if (b->by || b->sum) {
		bump(b->test, dev, b->by, b->sum);
	}
	return b->ret;
}

/* ---- the volume and copies of it ---- */

/* A hash of the whole file, over its blocks that are not zero */
static u64 print_of(struct kunit *test, const struct refs_fvol *f)
{
	static const u8 zero[4096];
	int fd = open(f->path, O_RDONLY);
	off_t at = 0, end;
	u64 h = 0;
	u8 b[4096];

	KUNIT_ASSERT_TRUE(test, fd >= 0);
	while ((at = lseek(fd, at, SEEK_DATA)) >= 0) {
		end = lseek(fd, at, SEEK_HOLE);
		for (at -= at % 4096; at < end; at += 4096) {
			KUNIT_ASSERT_EQ(test, pread(fd, b, 4096, at), 4096);
			if (!memcmp(b, zero, 4096))
				continue;
			h = refs_crc64_update(h, &at, sizeof(at));
			h = refs_crc64_update(h, b, 4096);
		}
	}
	close(fd);
	return h;
}

/* A volume with a file a.txt and a count that is 3 too high */
static void damaged(struct kunit *test, struct refs_fvol *f, const char *ver)
{
	struct nsop mk_a = { "a.txt", 0 };

	fvol_make(test, f, ver);
	KUNIT_ASSERT_EQ(test, fix_ns(f->dev, &mk_a), 0);
	bump(test, f->dev, 3, 0);
	fvol_reopen(test, f);
}

static struct refs_undo *saved(struct kunit *test, struct refs_undo *u)
{
	struct refs_undo *l = NULL;
	int fd = memfd_create("undo", 0);

	KUNIT_ASSERT_TRUE(test, fd >= 0);
	KUNIT_ASSERT_EQ(test, refs_undo_save(u, fd), 0);
	refs_undo_free(u);
	KUNIT_ASSERT_EQ(test, refs_undo_load(fd, LIMIT, &l), 0);
	close(fd);
	return l;
}

static enum refs_undo_state state(struct kunit *test, struct refs_undo *u,
				  struct refs_dev *dev)
{
	enum refs_undo_state st;

	KUNIT_ASSERT_EQ(test, refs_undo_state(u, dev, &st, NULL), 0);
	return st;
}

/* A right repair: nothing on the device before the write, then undone */
static void eng_right(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		struct bump b = { .test = test, .by = -3 };
		struct refs_fsck_step st = {
			"the counts", COUNT_BIT, 0, fix_count, &b
		};
		struct refs_strict_report r = {};
		struct refs_fsck_eng *e;
		struct refs_undo *u;
		enum refs_fsck_try res;
		struct refs_fvol f;
		char why[256] = "";
		u64 was;

		damaged(test, &f, vers[v]);
		was = print_of(test, &f);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e), 0);
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_report(e)->errors, 1);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &st, &res, why,
							sizeof(why)), 0);
		KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
		KUNIT_EXPECT_STREQ(test, why, "");
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_report(e)->errors, 0);
		KUNIT_EXPECT_EQ(test, print_of(test, &f), was);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_undo(e, LIMIT, &u), 0);
		u = saved(test, u);
		KUNIT_EXPECT_EQ(test, state(test, u, f.dev), REFS_UNDO_NONE);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, f.dev), 0);
		KUNIT_EXPECT_EQ(test, state(test, u, f.dev), REFS_UNDO_DONE);
		fvol_strict(test, &f, &r);
		KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
		refs_strict_free(&r);
		KUNIT_ASSERT_EQ(test, refs_undo_apply(u, f.dev), 0);
		KUNIT_EXPECT_EQ(test, print_of(test, &f), was);
		refs_undo_free(u);
		refs_fsck_eng_free(e);
		fvol_free(&f);
		}
}

/* Every wrong repair is dropped; the right one between them is kept */
static void eng_wrong(struct kunit *test)
{
	struct bump b[] = {
		{ .test = test, .by = -2 },
		{ .test = test, .by = -3, .ret = -EIO },
		{ .test = test, .by = 0 },
		{ .test = test, .by = -3 },
	};
	const struct {
		struct refs_fsck_step st;
		enum refs_fsck_try res;
		const char *why;
	} c[] = {
		/* another wrong value */
		{ { "x", COUNT_BIT, 0, fix_count, &b[0] },
		  REFS_FSCK_REFUSED, "still there" },
		/* the same, not chosen: a finding that was not there */
		{ { "x", 0, 0, fix_count, &b[0] }, REFS_FSCK_REFUSED, "new" },
		/* right, but the repair says it failed */
		{ { "x", COUNT_BIT, 0, fix_count, &b[1] },
		  REFS_FSCK_REFUSED, "could not be repaired" },
		{ { "x", COUNT_BIT, 0, fix_count, &b[2] },
		  REFS_FSCK_NOTHING, "" },
		{ { "x", COUNT_BIT, 0, fix_count, &b[3] }, REFS_FSCK_DONE, "" },
		/* sound volumes, but the files are not the same */
		{ { "x", 0, 0, fix_ns, &mk_b }, REFS_FSCK_REFUSED, "changed" },
		{ { "x", 0, 0, fix_ns, &hide_a }, REFS_FSCK_REFUSED,
		  "its record changed" },
	};
	struct refs_fsck_eng *e;
	struct refs_fvol f;
	unsigned int i, kept = 0;
	u64 was;

	damaged(test, &f, "3.14");
	was = print_of(test, &f);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e), 0);
	KUNIT_EXPECT_EQ(test, refs_fsck_eng_write(e, f.dev), -EINVAL);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		enum refs_fsck_try res;
		char why[256] = "";

		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &c[i].st, &res, why,
							sizeof(why)), 0);
		if (res != c[i].res || !strstr(why, c[i].why))
			printf("        # case %u: %d %s\n", i, res, why);
		KUNIT_EXPECT_EQ(test, res, c[i].res);
		KUNIT_EXPECT_NOT_NULL(test, strstr(why, c[i].why));
		kept += c[i].res == REFS_FSCK_DONE;
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_steps(e), kept);
	}
	KUNIT_EXPECT_EQ(test, print_of(test, &f), was);
	refs_fsck_eng_free(e);
	fvol_free(&f);
}

/*
 * Two steps that write the same blocks more than once: a cut at every
 * write, and with the last write torn, can be undone to the last byte
 */
static void eng_cut(struct kunit *test)
{
	struct bump b[] = {
		{ .test = test, .by = -3, .twice = true },
		{ .test = test, .sum = -5 },
	};
	struct refs_fsck_step st[] = {
		{ "the row", 0, 0, fix_count, &b[0] },
		{ "the sum", COUNT_BIT, 0, fix_count, &b[1] },
	};
	unsigned int seen[4] = {};
	struct refs_fsck_eng *e;
	struct refs_undo *u;
	struct refs_fvol f;
	bool more = true;
	u64 was;
	u32 k;

	damaged(test, &f, "3.7");
	bump(test, f.dev, 0, 5);
	was = print_of(test, &f);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e), 0);
	for (k = 0; k < ARRAY_SIZE(st); k++) {
		enum refs_fsck_try res;
		char why[256] = "";

		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &st[k], &res, why,
							sizeof(why)), 0);
		KUNIT_EXPECT_STREQ(test, why, "");
		KUNIT_ASSERT_EQ(test, res, REFS_FSCK_DONE);
	}
	KUNIT_EXPECT_EQ(test, refs_fsck_eng_steps(e), 2);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_undo(e, LIMIT, &u), 0);
	u = saved(test, u);
	for (k = 0; more; k++) {
		struct refs_wdev *w;
		int ret;

		KUNIT_ASSERT_EQ(test, refs_wdev_create(f.dev, &w), 0);
		refs_wdev_cut_at(w, k);
		ret = refs_fsck_eng_write(e, &w->dev);
		more = ret != 0;
		refs_wdev_free(w);
		ret = state(test, u, f.dev);
		KUNIT_ASSERT_NE(test, ret, REFS_UNDO_OTHER);
		seen[ret]++;
		KUNIT_ASSERT_EQ(test, refs_undo_apply(u, f.dev), 0);
		KUNIT_ASSERT_EQ(test, print_of(test, &f), was);
	}
	KUNIT_EXPECT_TRUE(test, seen[REFS_UNDO_NONE] && seen[REFS_UNDO_PART] &&
			  seen[REFS_UNDO_DONE]);
	refs_undo_free(u);
	refs_fsck_eng_free(e);
	fvol_free(&f);
}

/* Set bits in the flags of both checkpoints */
static int set_flags(struct refs_dev *dev, void *ctx)
{
	const struct bump *b = ctx;
	struct refs_fvol f = { .dev = dev };
	u8 *ck = kunit_kzalloc(b->test, 65536, GFP_KERNEL);
	int i;

	KUNIT_ASSERT_NOT_NULL(b->test, ck);
	fvol_reopen(b->test, &f);
	for (i = 0; i < 2; i++) {
		u64 off = f.vol->sb.ckpt_lcn[i] * 65536;

		KUNIT_ASSERT_EQ(b->test, refs_dev_read(dev, off, ck, 65536), 0);
		refs_put_le32(ck + REFS_CKPT_FLAGS_OFF,
			      refs_le32(ck + REFS_CKPT_FLAGS_OFF) | b->by);
		rb_ckpt_fix_csum(ck, 65536);
		KUNIT_ASSERT_EQ(b->test, refs_dev_write(dev, off, ck, 65536), 0);
	}
	refs_volume_close(f.vol);
	return 0;
}

/*
 * FR-025: a flag nobody knows bars every repair; a repair that would leave
 * one is dropped; damage alone, as in the other cases, does not bar
 */
static void eng_unknown(struct kunit *test)
{
	struct bump flag = { .test = test, .by = 0x40000000 };
	struct bump b = { .test = test, .by = -3 };
	struct refs_fsck_step bad = { "x", 0, 0, set_flags, &flag };
	struct refs_fsck_step good = { "x", COUNT_BIT, 0, fix_count, &b };
	struct refs_fsck_eng *e;
	enum refs_fsck_try res;
	struct refs_fvol f;
	char why[256] = "";

	damaged(test, &f, "3.14");
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e), 0);
	KUNIT_EXPECT_TRUE(test, !refs_fsck_eng_barred(e));
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &bad, &res, why,
						sizeof(why)), 0);
	KUNIT_EXPECT_EQ(test, res, REFS_FSCK_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(why, "the result is not supported"));
	refs_fsck_eng_free(e);

	set_flags(f.dev, &flag);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e), 0);
	KUNIT_EXPECT_NOT_NULL(test, refs_fsck_eng_barred(e));
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &good, &res, why,
						sizeof(why)), 0);
	KUNIT_EXPECT_EQ(test, res, REFS_FSCK_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(why, "no repair on this volume"));
	KUNIT_EXPECT_EQ(test, refs_fsck_eng_steps(e), 0);
	refs_fsck_eng_free(e);
	fvol_free(&f);
}

static struct kunit_case refs_fsck_eng_cases[] = {
	KUNIT_CASE(eng_right),
	KUNIT_CASE(eng_wrong),
	KUNIT_CASE(eng_cut),
	KUNIT_CASE(eng_unknown),
	{}
};

static struct kunit_suite refs_fsck_eng_suite = {
	.name = "refs_fsck_eng",
	.test_cases = refs_fsck_eng_cases,
};

kunit_test_suite(refs_fsck_eng_suite);
