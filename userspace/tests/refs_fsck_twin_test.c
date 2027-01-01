// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_twin_test.c - fsck.refs and the tables ReFS keeps twice (spec
 * 058 R3, R4, R5): one page of a copy broken, its root or its last page,
 * several at once, both of a pair, and object tables that differ; on fresh
 * and on Windows-made volumes. Userspace only; invented data.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "tests/refs_fsck_vol.h"

#define LIMIT		(64ULL << 20)
#define BIT_OF(c)	(1U << REFS_CLS_##c)
#define TWINS		(BIT_OF(OBJTAB) | BIT_OF(SYSTWIN) | BIT_OF(UPCASE))

/* The tables, the good twin next to each: roots 0 and 5, then objects */
static const u64 tab[] = { 0, 5, 0x500, 0x501, 0x7, 0x8 };

static const struct refs_fsck_step twins = {
	"the second copies", TWINS, 0, refs_fsck_fix_tables, NULL
};

static const struct refs_fsck_step tables = {
	"the bad tables", TWINS | BIT_OF(INTEG) | BIT_OF(PARENT), 0, refs_fsck_fix_tables, NULL
};

/* The rows of a table and the start of its root, as one number */
struct sum {
	u64 h;
	u64 rows;
	u64 last;	/* real cluster of the page read last, and the root's */
	u64 root;
};

static void hash(struct sum *s, const void *p, u32 n)
{
	const u8 *b = p;

	while (n--)
		s->h = (s->h ^ *b++) * 0x100000001b3ULL;
}

static int sum_row(void *ctx, const struct refs_row *row)
{
	struct sum *s = ctx;

	hash(s, row->key, row->key_len);
	hash(s, row->val, row->val_len);
	hash(s, &row->flags, sizeof(row->flags));
	s->rows++;
	return 0;
}

static void sum_page(void *ctx, const u64 *lcns, u32 n,
		     const struct refs_page *pg)
{
	struct sum *s = ctx;

	(void)n;
	if (!s->root)
		s->root = lcns[0];
	s->last = lcns[0];
}

/* Table @k of @dev; false when it is not there or cannot be read */
static bool sum_of(struct kunit *test, struct refs_dev *dev, unsigned int k,
		   struct sum *s)
{
	struct refs_volume *vol;
	struct refs_object o;
	struct refs_tree t = {};
	struct refs_page *pg;
	int ret = 0;

	memset(s, 0, sizeof(*s));
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	if (k < 2) {
		t.root = &vol->ck.roots[tab[k]];
		t.table_id = vol->ck.groots[tab[k]].table_id;
	} else {
		ret = refs_obj_lookup(vol, tab[k], &o);
		t.root = &o.root;
		t.table_id = tab[k];
	}
	vol->pc.seen = sum_page;
	vol->pc.seen_ctx = s;
	if (!ret)
		ret = refs_tree_iter(&t, sum_row, s, NULL);
	vol->pc.seen = NULL;
	if (!ret && !refs_tree_root(&t, &pg)) {
		/* the index root less its page count (F-BTREE-023) */
		hash(s, pg->data + REFS_HDR_SIZE, 0x18);
		hash(s, pg->data + REFS_HDR_SIZE + 0x20, pg->ihdr -
		     REFS_HDR_SIZE - 0x20);
		refs_page_put(pg);
	}
	refs_volume_close(vol);
	return !ret;
}

/* One byte of the page at cluster @lcn */
static void spoil(struct kunit *test, struct refs_dev *dev, u64 lcn)
{
	struct refs_volume *vol;
	u64 off;
	u8 *b;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	off = lcn * vol->vbr.cluster_size;
	b = malloc(4096);
	KUNIT_ASSERT_TRUE(test, b);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, off, b, 4096), 0);
	b[0x7F] ^= 0x10;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, off, b, 4096), 0);
	free(b);
	refs_volume_close(vol);
}

static u32 left(const struct refs_fsck_eng *e)
{
	const struct refs_strict_report *r = refs_fsck_eng_report(e);

	return r->errors + r->warnings;
}

/* The tables to break (bit per entry of tab[]), all at once */
static const u8 sets[] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x15, 0x2A };

/* Each set on @dev, @last: at the page read last; returns how many ran */
static unsigned int each(struct kunit *test, struct refs_dev *dev,
			 const char *name, bool last, u32 found)
{
	unsigned int i, k, ran = 0;

	for (i = 0; i < ARRAY_SIZE(sets); i++) {
		struct sum was[ARRAY_SIZE(tab)], now;
		enum refs_fsck_try res;
		struct refs_fsck_eng *e;
		struct refs_dev *ovl;
		char why[256] = "";
		bool skip = false;

		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl),
				0);
		for (k = 0; k < ARRAY_SIZE(tab); k++) {
			if (!sum_of(test, dev, k, &was[k]))
				skip = true;
			if ((sets[i] & (1U << k)) && last &&
			    was[k].last == was[k].root)
				skip = true;	/* one page: the other round */
		}
		for (k = 0; !skip && k < ARRAY_SIZE(tab); k++)
			if (sets[i] & (1U << k))
				spoil(test, ovl, last ? was[k].last :
				      was[k].root);
		if (skip) {
			refs_dev_put(ovl);
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, NULL, &e),
				0);
		KUNIT_EXPECT_GT(test, left(e), found);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &twins, &res, why,
							sizeof(why)), 0);
		if (res != REFS_FSCK_DONE)
			printf("        # %s set 0x%x last %d: %d %s\n", name,
			       sets[i], last, res, why);
		KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
		KUNIT_EXPECT_EQ(test, left(e), found);
		if (res == REFS_FSCK_DONE) {
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, ovl), 0);
			/* what the table was before it broke */
			for (k = 2; k < ARRAY_SIZE(tab); k++) {
				KUNIT_EXPECT_TRUE(test, sum_of(test, ovl, k,
							       &now));
				if (now.h != was[k].h)
					printf("        # %s set 0x%x table 0x%llx differs\n",
					       name, sets[i],
					       (unsigned long long)tab[k]);
				KUNIT_EXPECT_EQ(test, now.h, was[k].h);
				KUNIT_EXPECT_EQ(test, now.rows, was[k].rows);
			}
			ran++;
		}
		refs_fsck_eng_free(e);
		refs_dev_put(ovl);
	}
	return ran;
}

static void twin_each(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7", "3.14" };
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		struct refs_fvol f;

		fvol_make(test, &f, vers[v]);
		KUNIT_EXPECT_EQ(test, each(test, f.dev, vers[v], false, 0),
				(unsigned int)ARRAY_SIZE(sets));
		each(test, f.dev, vers[v], true, 0);
		fvol_free(&f);
	}
}

static bool any_row(const struct refs_row *row)
{
	return row->val_len > 0x20;
}

/* Two readable object tables: the first one counts (F-WR-015) */
static void twin_differ(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7", "3.14" };
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		enum refs_fsck_try res;
		struct refs_fsck_eng *e;
		struct refs_fvol f;
		char why[256] = "";
		struct sum was, now;
		u8 *pg, *val;
		u32 len;

		fvol_make(test, &f, vers[v]);
		pg = fvol_root(test, &f, REFS_ROOT_OBJECT2);
		val = fvol_row(test, &f, REFS_ROOT_OBJECT2, pg, any_row, &len);
		val[0x18] ^= 1;		/* its log position (F-OBJ-009) */
		fvol_put_root(test, &f, REFS_ROOT_OBJECT2, pg, true);
		fvol_reopen(test, &f);
		KUNIT_ASSERT_TRUE(test, sum_of(test, f.dev, 0, &was));
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e),
				0);
		KUNIT_EXPECT_EQ(test, left(e), 1);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &twins, &res, why,
							sizeof(why)), 0);
		if (res != REFS_FSCK_DONE)
			printf("        # %s: %d %s\n", vers[v], res, why);
		KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
		KUNIT_EXPECT_EQ(test, left(e), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, f.dev), 0);
		for (len = 0; len < 2; len++) {
			KUNIT_EXPECT_TRUE(test, sum_of(test, f.dev, len, &now));
			KUNIT_EXPECT_EQ(test, now.h, was.h);
		}
		refs_fsck_eng_free(e);
		fvol_free(&f);
	}
}

/* Both of a pair: nothing to build it from, nothing is written */
static void twin_both(struct kunit *test)
{
	unsigned int k;

	for (k = 2; k < ARRAY_SIZE(tab); k += 2) {
		enum refs_fsck_try res;
		struct refs_fsck_eng *e;
		struct refs_fvol f;
		char why[256] = "";
		struct sum s[2];

		fvol_make(test, &f, "3.7");
		KUNIT_ASSERT_TRUE(test, sum_of(test, f.dev, k, &s[0]));
		KUNIT_ASSERT_TRUE(test, sum_of(test, f.dev, k + 1, &s[1]));
		spoil(test, f.dev, s[0].root);
		spoil(test, f.dev, s[1].root);
		if (!refs_fsck_eng_new(f.dev, LIMIT, NULL, &e)) {
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &twins, &res,
								why,
								sizeof(why)), 0);
			KUNIT_EXPECT_EQ(test, res, REFS_FSCK_REFUSED);
			refs_fsck_eng_free(e);
		}
		fvol_free(&f);
	}
}

/* The root page of global root @idx, and where it lies */
static void root_page(struct kunit *test, struct refs_dev *dev, int idx, u8 *pg,
		      u32 *size, u32 *ihdr, u64 *lcn)
{
	struct sum s = {};
	struct refs_volume *vol;
	struct refs_tree t = {};
	struct refs_page *p;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &vol->ck.roots[idx];
	t.table_id = vol->ck.groots[idx].table_id;
	vol->pc.seen = sum_page;
	vol->pc.seen_ctx = &s;
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &p), 0);
	memcpy(pg, p->data, p->size);
	*size = p->size;
	*ihdr = p->ihdr;
	*lcn = s.root;
	refs_page_put(p);
	vol->pc.seen = NULL;
	refs_volume_close(vol);
}

/*
 * R6 on @dev; when @more the first object table copy and the parent-child
 * table are bad too. The page
 * of F-WR-085: the root area as it was but for the counts, no row, nothing
 * between the index header and the end.
 */
static void integ_one(struct kunit *test, struct refs_dev *dev,
		      const char *name, bool more, u32 found)
{
	static u8 was[65536], now[65536];
	enum refs_fsck_try res;
	struct refs_fsck_eng *e;
	struct refs_dev *ovl;
	char why[256] = "";
	u32 size, ihdr, i, nz = 0;
	struct sum s;
	u64 lcn;

	root_page(test, dev, REFS_ROOT_INTEGRITY, was, &size, &ihdr, &lcn);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl), 0);
	if (more) {
		KUNIT_ASSERT_TRUE(test, sum_of(test, dev, 0, &s));
		spoil(test, ovl, s.root);
		root_page(test, dev, REFS_ROOT_PARENT_CHILD, now, &size, &i,
			  &s.root);
		spoil(test, ovl, s.root);
	}
	spoil(test, ovl, lcn);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, NULL, &e), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &tables, &res, why,
						sizeof(why)), 0);
	if (res != REFS_FSCK_DONE)
		printf("        # %s more %d: %d %s\n", name, more, res, why);
	KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
	KUNIT_EXPECT_EQ(test, left(e), found);
	if (res == REFS_FSCK_DONE) {
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, ovl), 0);
		root_page(test, ovl, REFS_ROOT_INTEGRITY, now, &size, &i, &lcn);
		KUNIT_EXPECT_EQ(test, i, ihdr);
		/* the root area: all but the row count at +0x20 */
		KUNIT_EXPECT_EQ(test, memcmp(was + 0x50, now + 0x50, 0x20), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(now + 0x70), 0);
		KUNIT_EXPECT_EQ(test, memcmp(was + 0x78, now + 0x78,
					     ihdr - 0x78), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(now + ihdr), 0x28);
		KUNIT_EXPECT_EQ(test, refs_le32(now + ihdr + 4), 0x28);
		KUNIT_EXPECT_EQ(test, refs_le32(now + ihdr + 8),
				size - ihdr - 0x28);
		KUNIT_EXPECT_EQ(test, refs_le32(now + ihdr + 0x10), size - ihdr);
		KUNIT_EXPECT_EQ(test, refs_le32(now + ihdr + 0x14), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(now + ihdr + 0x20), size - ihdr);
		for (i = ihdr + 0x28; i < size; i++)
			nz += !!now[i];
		KUNIT_EXPECT_EQ(test, nz, 0);
	}
	refs_fsck_eng_free(e);
	refs_dev_put(ovl);
}

static void integ_each(struct kunit *test)
{
	static const char *const vers[] = { "3.7", "3.14" };
	enum refs_fsck_try res;
	struct refs_fsck_eng *e;
	struct refs_fvol f;
	char why[256] = "";
	static u8 pg[65536];
	unsigned int v;
	u32 size, ihdr;
	u64 lcn;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		fvol_make(test, &f, vers[v]);
		integ_one(test, f.dev, vers[v], false, 0);
		integ_one(test, f.dev, vers[v], true, 0);
		fvol_free(&f);
	}
	/* 3.4: no known answer, nothing is written */
	fvol_make(test, &f, "3.4");
	root_page(test, f.dev, REFS_ROOT_INTEGRITY, pg, &size, &ihdr, &lcn);
	spoil(test, f.dev, lcn);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &tables, &res, why,
						sizeof(why)), 0);
	KUNIT_EXPECT_EQ(test, res, REFS_FSCK_REFUSED);
	refs_fsck_eng_free(e);
	fvol_free(&f);
}

static void twin_lab(struct kunit *test)
{
	static const char *const lab[] = {
		"4kn/exp136_after.raw", "w20steps/exp184_step01.raw",
		"w20steps/exp188_step04.raw", "w20steps/exp206_step01.raw",
		"w20steps/exp210_step02.raw", "w20steps/exp213_step04.raw",
		"w20steps/exp384_step02.raw", "forensics/exp140_step05.raw",
	};
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i, ran[2] = {}, ninteg = 0;
	struct refs_volume *vol;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		struct refs_fsck_eng *e;
		struct refs_dev *dev;
		char path[512];
		u32 found;

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(dev, LIMIT, NULL, &e),
				0);
		found = left(e);
		refs_fsck_eng_free(e);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		if (vol->vbr.minor >= 7) {
			integ_one(test, dev, lab[i], false, found);
			ninteg++;
		}
		refs_volume_close(vol);
		ran[0] += each(test, dev, lab[i], false, found);
		ran[1] += each(test, dev, lab[i], true, found);
		refs_dev_put(dev);
	}
	printf("        # repairs: %u of a root page, %u of a last page, %u of root 11\n",
	       ran[0], ran[1], ninteg);
	KUNIT_EXPECT_TRUE(test, ran[0] && ran[1] && ninteg);
}

static struct kunit_case refs_fsck_twin_cases[] = {
	KUNIT_CASE(twin_each),
	KUNIT_CASE(twin_differ),
	KUNIT_CASE(twin_both),
	KUNIT_CASE(integ_each),
	KUNIT_CASE(twin_lab),
	{}
};

static struct kunit_suite refs_fsck_twin_suite = {
	.name = "refs_fsck_twin",
	.test_cases = refs_fsck_twin_cases,
};

kunit_test_suite(refs_fsck_twin_suite);
