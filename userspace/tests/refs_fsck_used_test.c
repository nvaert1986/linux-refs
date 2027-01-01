// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_used_test.c - fsck.refs and the counters of tables and
 * containers (spec 058 R11): wrong ones on Windows-made volumes, put back.
 * Userspace only.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_ckpt.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "refs_wtx.h"

#define LIMIT	(64ULL << 20)
#define STEP	((1U << REFS_CLS_CONT) | (1U << REFS_CLS_ROWS))

static const char *const lab[] = {
	"4kn/exp136_after.raw", "w20steps/exp184_step01.raw",
	"w20steps/exp188_step04.raw", "w20steps/exp201_step00.raw",
	"w20steps/exp206_step01.raw", "w20steps/exp210_step02.raw",
	"w20steps/exp213_step04.raw", "w20steps/exp384_step02.raw",
	"forensics/exp140_step05.raw", "upgrade/exp034_after.raw",
};

static const struct refs_fsck_step step = {
	"the counters", STEP, 0, refs_fsck_fix_used, NULL
};

struct made {
	u32 rows;
	u32 conts;
};

/*
 * Row counts of the root directory (above), of the object table and of the
 * security table (below); the counters of the last container on 3.1 to 3.4
 */
static int hurt(struct refs_ns *ns, struct refs_wtx *tx,
		const struct refs_strict_report *map, void *ctx)
{
	const struct refs_alloc *al = tx->al_ctx;
	struct made *m = ctx;
	int ret;

	(void)ns;
	(void)map;
	ret = refs_fsck_set_rows(tx, 0x600, 0, 1000);
	if (!ret)
		ret = refs_fsck_set_rows(tx, 0x530, 0, 0);
	if (!ret)
		ret = refs_fsck_set_rows(tx, 0, REFS_ROOT_PARENT_CHILD, 0);
	m->rows = 3;
	if (!ret && tx->pc->v->minor <= 4) {
		const struct refs_acont *c = &al->cont[al->ncont - 1];
		u64 id = c->id, was = c->alloc;

		ret = refs_fsck_set_cont(tx, id, 0x20, was + 5);
		if (!ret)
			ret = refs_fsck_set_cont(tx, id, 0x28, 77);
		m->conts = 2;
	}
	return ret;
}

static u32 count(const struct refs_strict_report *r, enum refs_strict_cls cls)
{
	u32 i, n = 0;

	for (i = 0; i < r->nfix; i++)
		n += r->fix[i].cls == cls;
	return n;
}

static void used_lab(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i, conts = 0;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		struct refs_fsck_list was = {}, now = {};
		struct refs_strict_report r = {};
		enum refs_fsck_try res;
		struct refs_dev *dev, *ovl;
		struct refs_volume *vol;
		struct refs_fsck_eng *e;
		char path[512], why[256] = "";
		struct made m = {};
		u32 found;
		int ret;

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &was), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		found = r.errors + r.warnings;
		refs_strict_free(&r);
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl),
				0);
		ret = refs_fsck_commit(ovl, NULL, NULL, hurt, &m);
		if (ret)
			printf("        # %s: not damaged (%d)\n", lab[i], ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		/* the damage is there, and seen */
		KUNIT_ASSERT_EQ(test, refs_volume_open(ovl, NULL, &vol), 0);
		r = (struct refs_strict_report){ .keep = true };
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		if (count(&r, REFS_CLS_ROWS) != m.rows ||
		    count(&r, REFS_CLS_CONT) != m.conts)
			printf("        # %s: %u rows, %u containers seen\n",
			       lab[i], count(&r, REFS_CLS_ROWS),
			       count(&r, REFS_CLS_CONT));
		KUNIT_EXPECT_EQ(test, count(&r, REFS_CLS_ROWS), m.rows);
		KUNIT_EXPECT_EQ(test, count(&r, REFS_CLS_CONT), m.conts);
		refs_strict_free(&r);
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, NULL, &e),
				0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &step, &res, why,
							sizeof(why)), 0);
		if (res != REFS_FSCK_DONE)
			printf("        # %s: %d %s\n", lab[i], res, why);
		KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_report(e)->errors +
				refs_fsck_eng_report(e)->warnings, found);
		if (refs_fsck_eng_steps(e))
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, ovl), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(ovl, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &now), 0);
		KUNIT_EXPECT_TRUE(test, refs_fsck_list_same(&was, &now, 0, why,
							    sizeof(why)));
		conts += m.conts;
		refs_fsck_list_free(&was);
		refs_fsck_list_free(&now);
		refs_volume_close(vol);
		refs_fsck_eng_free(e);
		refs_dev_put(ovl);
		refs_dev_put(dev);
	}
	printf("        # %u container counters\n", conts);
	KUNIT_EXPECT_NE(test, conts, 0);
}

static struct kunit_case refs_fsck_used_cases[] = {
	KUNIT_CASE(used_lab),
	{}
};

static struct kunit_suite refs_fsck_used_suite = {
	.name = "refs_fsck_used",
	.test_cases = refs_fsck_used_cases,
};

kunit_test_suite(refs_fsck_used_suite);
