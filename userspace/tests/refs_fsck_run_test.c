// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_run_test.c - a whole repair and its undo (spec 058 FR-002,
 * FR-023, FR-040 to FR-042) on Windows-made volumes with several kinds of
 * damage at once. Userspace only; invented damage.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_ckpt.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "refs_wtx.h"

#define LIMIT	(64ULL << 20)

static const char *const lab[] = {
	"w20steps/exp184_step01.raw", "w20steps/exp206_step01.raw",
	"w20steps/exp213_step04.raw", "upgrade/exp034_after.raw",
};

/* What the user says to each question */
struct user {
	int says;
	u32 asked;
};

static int user_ask(void *ctx, const char *question)
{
	struct user *u = ctx;

	(void)question;
	u->asked++;
	return u->says;
}

/* A wrong row count in two tables and clusters that nothing owns */
static int hurt(struct refs_ns *ns, struct refs_wtx *tx,
		const struct refs_strict_report *map, void *ctx)
{
	struct refs_alloc *al = tx->al_ctx;
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u32 *lost = ctx, i;
	int ret;

	(void)ns;
	(void)map;
	ret = refs_fsck_set_rows(tx, 0x600, 0, 1000);
	if (!ret)
		ret = refs_fsck_set_rows(tx, 0, REFS_ROOT_PARENT_CHILD, 0);
	/* the last row with a bitmap and room: far from the commit's pages */
	for (i = t->n; !ret && i-- > 0;) {
		const struct refs_arow *r = &t->rows[i];
		u64 k;

		if (!r->bm || r->free < 64 || r->pinned)
			continue;
		for (k = 0; k < r->len; k++)
			if (!(r->bm[k / 8] & (1 << (k % 8))))
				break;
		ret = refs_atable_set(al, REFS_AT_MEDIUM, r->start + k, 1,
				      false);
		*lost = !ret;
		break;
	}
	return ret;
}

/* Every byte of the two devices that differs, up to the first */
static bool same_dev(struct refs_dev *a, struct refs_dev *b, const u64 *at,
		     u32 n)
{
	u8 x[4096], y[4096];
	u32 i;

	for (i = 0; i < n; i++)
		if (refs_dev_read(a, at[i], x, sizeof(x)) ||
		    refs_dev_read(b, at[i], y, sizeof(y)) ||
		    memcmp(x, y, sizeof(x)))
			return false;
	return true;
}

static void run_one(struct kunit *test, struct refs_dev *dev, const char *name,
		    FILE *out)
{
	struct refs_fsck_list was = {}, now = {};
	struct refs_strict_report r = {};
	struct refs_dev *hurtdev, *work;
	struct refs_volume *vol;
	struct user user = {};
	char undo[] = "/tmp/refs-fsck-run-XXXXXX", why[256];
	struct refs_fsck_run run = {
		.ask = user_ask, .ask_ctx = &user, .out = out,
	};
	const u64 at[] = { 0 };
	u32 lost = 0, found, code, i;
	struct stat st;
	int fd;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &was), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
	found = r.errors + r.warnings;
	refs_strict_free(&r);
	refs_volume_close(vol);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &hurtdev), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_commit(hurtdev, NULL, NULL, hurt, &lost),
			0);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(hurtdev, false, LIMIT, &work), 0);
	fd = mkstemp(undo);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(undo);
	run.dev = work;
	run.undo_file = undo;

	/* no to everything, then nobody there: nothing is written */
	code = refs_fsck_repair(&run);
	KUNIT_EXPECT_EQ(test, code & ~REFS_FSCK_EXIT_LEFT, 0U);
	KUNIT_EXPECT_EQ(test, user.asked, 1 + lost);
	KUNIT_EXPECT_NE(test, access(undo, F_OK), 0);
	user.says = -ECANCELED;
	KUNIT_EXPECT_EQ(test, refs_fsck_repair(&run), REFS_FSCK_EXIT_CANCEL);
	KUNIT_EXPECT_NE(test, access(undo, F_OK), 0);

	/* yes */
	user.says = 1;
	code = refs_fsck_repair(&run);
	if (!(code & REFS_FSCK_EXIT_FIXED))
		printf("        # %s: exit %u\n", name, code);
	KUNIT_EXPECT_TRUE(test, code & REFS_FSCK_EXIT_FIXED);
	KUNIT_ASSERT_EQ(test, stat(undo, &st), 0);
	KUNIT_EXPECT_EQ(test, st.st_mode & 0777, 0600U);
	KUNIT_ASSERT_EQ(test, refs_volume_open(work, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
	for (i = 0; r.errors + r.warnings != found && i < r.n; i++)
		if (r.f[i].sev != REFS_STRICT_INFO)
			printf("        # %s: left: %s %s\n", name,
			       r.f[i].check, r.f[i].text);
	KUNIT_EXPECT_EQ(test, r.errors + r.warnings, found);
	refs_strict_free(&r);
	KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &now), 0);
	KUNIT_EXPECT_TRUE(test, refs_fsck_list_same(&was, &now, 0, why,
						    sizeof(why)));
	refs_fsck_list_free(&now);
	refs_volume_close(vol);

	/* and back: the damage as it was, twice asked is no harm */
	KUNIT_EXPECT_EQ(test, refs_fsck_unrepair(&run), REFS_FSCK_EXIT_OK);
	KUNIT_EXPECT_EQ(test, refs_fsck_unrepair(&run), REFS_FSCK_EXIT_OK);
	KUNIT_EXPECT_TRUE(test, same_dev(hurtdev, work, at, 1));
	KUNIT_ASSERT_EQ(test, refs_volume_open(work, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
	KUNIT_EXPECT_GT(test, r.errors + r.warnings, found);
	refs_strict_free(&r);
	refs_volume_close(vol);

	unlink(undo);
	refs_fsck_list_free(&was);
	refs_dev_put(work);
	refs_dev_put(hurtdev);
}

static void run_lab(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i;
	FILE *out;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	out = fopen(getenv("REFS_FSCK_OUT") ?: "/dev/null", "a");
	KUNIT_ASSERT_NOT_NULL(test, out);
	setenv("REFS_TEST_FSCK_ALL", "1", 1);
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		struct refs_dev *dev;
		char path[512];

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		run_one(test, dev, lab[i], out);
		refs_dev_put(dev);
	}
	unsetenv("REFS_TEST_FSCK_ALL");
	fclose(out);
}

static struct kunit_case refs_fsck_run_cases[] = {
	KUNIT_CASE(run_lab),
	{}
};

static struct kunit_suite refs_fsck_run_suite = {
	.name = "refs_fsck_run",
	.test_cases = refs_fsck_run_cases,
};

kunit_test_suite(refs_fsck_run_suite);
