// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_parent_test.c - fsck.refs and the parent-child table (spec 058
 * R7): rows missing, rows for folders that are not there, rows with the
 * wrong parent, a bad page; on Windows-made volumes. Userspace only;
 * invented data.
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
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "refs_wobj.h"
#include "refs_wtx.h"

#define LIMIT		(64ULL << 20)
#define MAX_PC		4096

static const char *const lab[] = {
	"4kn/exp136_after.raw", "w20steps/exp184_step01.raw",
	"w20steps/exp188_step04.raw", "w20steps/exp206_step01.raw",
	"w20steps/exp210_step02.raw", "w20steps/exp213_step04.raw",
	"w20steps/exp384_step02.raw", "forensics/exp140_step05.raw",
};

struct pcs {
	struct refs_pc r[MAX_PC];
	u32 n;
};

static int pc_one(void *ctx, const struct refs_row *row)
{
	struct pcs *p = ctx;

	if (p->n == MAX_PC)
		return -E2BIG;
	return refs_pc_parse(row, &p->r[p->n++]);
}

static int pcs_of(struct refs_volume *vol, struct pcs *p)
{
	struct refs_tree t = {
		.pc = &vol->pc, .cmap = &vol->cmap,
		.root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
		.table_id = 0x03,
	};

	p->n = 0;
	return refs_tree_iter(&t, pc_one, p, NULL);
}

enum how {
	GONE,		/* the rows of all user folders are missing */
	WRONG,		/* the last folder is said to be in another one */
	DANGLING,	/* a row names a folder that is not there */
	PAGE,		/* the table's page is bad */
	KINDS
};

static const struct refs_fsck_step parent = {
	"the parent folders", 1U << REFS_CLS_PARENT, 0, refs_fsck_fix_tables,
	NULL
};

static const struct refs_fsck_step lost = {
	"the lost clusters", 1U << REFS_CLS_LEAK, 0, refs_fsck_fix_leak, NULL
};

struct hurt {
	enum how how;
	struct pcs *was;
};

static int hurt(struct refs_ns *ns, struct refs_wtx *tx,
		const struct refs_strict_report *map, void *ctx)
{
	const struct hurt *h = ctx;
	int ret = 0;
	u32 i;

	(void)ns;
	(void)map;
	if (h->how == DANGLING)
		return refs_pc_add(tx, 0x600, 0x7FFF0);
	if (h->how == WRONG) {
		const struct refs_pc *l = &h->was->r[0];

		for (i = 0; i < h->was->n; i++)
			if (h->was->r[i].child > l->child)
				l = &h->was->r[i];
		ret = refs_pc_remove(tx, l->parent, l->child);
		return ret ? ret : refs_pc_add(tx, 0x520, l->child);
	}
	for (i = 0; !ret && i < h->was->n; i++)
		if (h->was->r[i].child > 0x700)
			ret = refs_pc_remove(tx, h->was->r[i].parent,
					     h->was->r[i].child);
	return ret;
}

static u32 count(const struct refs_strict_report *r, enum refs_strict_cls cls)
{
	u32 i, n = 0;

	for (i = 0; i < r->n; i++)
		n += r->f[i].at.cls == cls;
	return n;
}

/*
 * A folder without its row is no reason to take the clusters of its files
 * for lost ones (FR-024)
 */
static void parent_no_leak(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	static struct pcs was;
	unsigned int i;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		struct hurt h = { GONE, &was };
		struct refs_strict_report r = {};
		struct refs_dev *dev, *ovl;
		struct refs_volume *vol;
		char path[512];
		u32 before;
		int ret;

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, pcs_of(vol, &was), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		before = count(&r, REFS_CLS_LEAK);
		refs_strict_free(&r);
		memset(&r, 0, sizeof(r));
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl),
				0);
		ret = refs_fsck_commit(ovl, NULL, NULL, hurt, &h);
		if (ret)
			printf("        # %s: not damaged (%d)\n", lab[i], ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(ovl, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		if (count(&r, REFS_CLS_LEAK) != before)
			printf("        # %s: %u leaks reported, %u before\n",
			       lab[i], count(&r, REFS_CLS_LEAK), before);
		KUNIT_EXPECT_EQ(test, count(&r, REFS_CLS_LEAK), before);
		refs_strict_free(&r);
		refs_volume_close(vol);
		refs_dev_put(ovl);
		refs_dev_put(dev);
	}
}

static void seen(void *ctx, const u64 *lcns, u32 n, const struct refs_page *pg)
{
	(void)n;
	(void)pg;
	*(u64 *)ctx = lcns[0];
}

static void spoil_page(struct kunit *test, struct refs_dev *dev)
{
	struct refs_volume *vol;
	struct refs_page *pg;
	struct refs_tree t;
	u8 b[4096];
	u64 off;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	t = (struct refs_tree){
		.pc = &vol->pc, .cmap = &vol->cmap,
		.root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
		.table_id = 0x03,
	};
	vol->pc.seen = seen;
	vol->pc.seen_ctx = &off;
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
	vol->pc.seen = NULL;
	refs_page_put(pg);
	off *= vol->vbr.cluster_size;
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, off, b, sizeof(b)), 0);
	b[0x7F] ^= 0x10;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, off, b, sizeof(b)), 0);
	refs_volume_close(vol);
}

/* Each kind of damage, repaired: the table Windows had */
static void parent_each(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	static struct pcs was, now;
	unsigned int i, k, ran[KINDS] = {};

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < KINDS * ARRAY_SIZE(lab); i++) {
		struct hurt h = { i % KINDS, &was };
		const char *name = lab[i / KINDS];
		struct refs_strict_report r = {};
		struct refs_dev *dev, *ovl;
		enum refs_fsck_try res;
		struct refs_fsck_eng *e;
		struct refs_volume *vol;
		char path[512], why[256] = "";
		u32 found;
		int ret = 0;

		snprintf(path, sizeof(path), "%s/%s", dir, name);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, pcs_of(vol, &was), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		found = r.errors + r.warnings;
		refs_strict_free(&r);
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl),
				0);
		if (h.how == PAGE)
			spoil_page(test, ovl);
		else
			ret = refs_fsck_commit(ovl, NULL, NULL, hurt, &h);
		if (ret)
			printf("        # %s: not damaged (%d)\n", name, ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, NULL, &e),
				0);
		/* the lost clusters first: nothing may go */
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &lost, &res, why,
							sizeof(why)), 0);
		KUNIT_EXPECT_NE(test, res, REFS_FSCK_DONE);
		if (count(refs_fsck_eng_report(e), REFS_CLS_PARENT)) {
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &parent, &res,
								why,
								sizeof(why)), 0);
			if (res != REFS_FSCK_DONE)
				printf("        # %s kind %u: %d %s\n", name,
				       h.how, res, why);
			KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
			ran[h.how]++;
		} else {
			/* no folder of a user: nothing was missing */
			KUNIT_EXPECT_EQ(test, h.how, GONE);
		}
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_report(e)->errors +
				refs_fsck_eng_report(e)->warnings, found);
		if (refs_fsck_eng_steps(e))
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, ovl), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(ovl, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, pcs_of(vol, &now), 0);
		KUNIT_EXPECT_EQ(test, now.n, was.n);
		for (k = 0; k < now.n && k < was.n; k++)
			if (now.r[k].parent != was.r[k].parent ||
			    now.r[k].child != was.r[k].child)
				break;
		if (k != was.n)
			printf("        # %s kind %u: row %u of %u differs\n",
			       name, h.how, k, was.n);
		KUNIT_EXPECT_EQ(test, k, was.n);
		refs_volume_close(vol);
		refs_fsck_eng_free(e);
		refs_dev_put(ovl);
		refs_dev_put(dev);
	}
	printf("        # repaired: %u missing, %u wrong, %u dangling, %u bad pages\n",
	       ran[GONE], ran[WRONG], ran[DANGLING], ran[PAGE]);
}

static struct kunit_case refs_fsck_parent_cases[] = {
	KUNIT_CASE(parent_no_leak),
	KUNIT_CASE(parent_each),
	{}
};

static struct kunit_suite refs_fsck_parent_suite = {
	.name = "refs_fsck_parent",
	.test_cases = refs_fsck_parent_cases,
};

kunit_test_suite(refs_fsck_parent_suite);
