// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_replay_test.c - fsck.refs on volumes that were not shut down
 * cleanly (spec 058 FR-043, FR-050, FR-051): Windows volumes copied live or
 * cut off, the files after the replay against the read-only replay, what is
 * lost space given back, and the undo. In memory. Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_ckpt.h"
#include "refs_crc.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wver.h"
#include "refs_fsck_vol.h"
#include "tests/refs_build.h"

#define LIMIT	(256ULL << 20)
#define CHUNK	0x100000U
#define V1X_CKPT_SELF	0x80	/* the builder's place of the self checksum */

static const char *const lab[] = {
	"exp044_live", "exp044_cut", "exp045_live", "exp045_cut",
	"exp046_live", "exp046_cut", "exp066_live", "exp066_cut",
	"exp110_live", "exp110_cut",
};

/* What to say to the question about the replay, and how often it came */
struct user {
	int replay;
	u32 replays;
	u32 others;
};

static int user_ask(void *ctx, const char *question)
{
	struct user *u = ctx;

	if (strstr(question, "as a mount does")) {
		u->replays++;
		return u->replay;
	}
	u->others++;
	return 1;
}

static bool same(struct kunit *test, struct refs_dev *x, struct refs_dev *y)
{
	u8 *a = malloc(CHUNK), *b = malloc(CHUNK);
	bool eq = true;
	u64 at;

	KUNIT_ASSERT_TRUE(test, a && b);
	for (at = 0; eq && at < x->size; at += CHUNK) {
		u32 n = x->size - at < CHUNK ? (u32)(x->size - at) : CHUNK;

		KUNIT_ASSERT_EQ(test, refs_dev_read(x, at, a, n), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(y, at, b, n), 0);
		eq = !memcmp(a, b, n);
	}
	free(a);
	free(b);
	return eq;
}

/* The files a read-only mount shows: after its replay in memory (041) */
static void files_of(struct kunit *test, struct refs_dev *dev,
		     struct refs_fsck_list *l)
{
	struct refs_replay r = {};
	struct refs_volume *vol;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
	if (!vol->vbr.v1x) {
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_replay_prepare(dev, NULL,
							  REFS_REPLAY_MEMORY, 0,
							  &r), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(r.dev ? r.dev : dev,
						       NULL, &vol), 0);
	}
	KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, l), 0);
	refs_volume_close(vol);
	if (r.dev)
		refs_dev_put(r.dev);
}

static void one(struct kunit *test, const char *name, struct refs_dev *dev,
		FILE *out)
{
	char undo[] = "/tmp/refs-fsck-replay-XXXXXX", why[256] = "";
	struct refs_fsck_list was = {}, now = {};
	struct user user = { .replay = 0 };
	struct refs_fsck_run run = {
		.ask = user_ask, .ask_ctx = &user, .undo_file = undo,
		.out = out,
	};
	struct refs_strict_report r = {};
	struct refs_volume *vol;
	struct refs_dev *work;
	int fd, code;
	u32 i;

	files_of(test, dev, &was);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &work), 0);
	fd = mkstemp(undo);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(undo);
	run.dev = work;

	/* no: nothing else is asked, nothing written */
	code = refs_fsck_repair(&run);
	KUNIT_EXPECT_EQ(test, code & ~REFS_FSCK_EXIT_LEFT, 0);
	KUNIT_EXPECT_EQ(test, user.replays, 1U);
	KUNIT_EXPECT_EQ(test, user.others, 0U);
	KUNIT_EXPECT_NE(test, access(undo, F_OK), 0);
	KUNIT_EXPECT_EQ(test, refs_rovl_bytes(work), 0ULL);
	user.replay = -ECANCELED;
	KUNIT_EXPECT_EQ(test, refs_fsck_repair(&run), REFS_FSCK_EXIT_CANCEL);
	KUNIT_EXPECT_EQ(test, refs_rovl_bytes(work), 0ULL);

	/* yes: clean, all lost space back, the same files */
	user.replay = 1;
	code = refs_fsck_repair(&run);
	KUNIT_EXPECT_EQ(test, code, REFS_FSCK_EXIT_FIXED);
	KUNIT_ASSERT_EQ(test, refs_volume_open(work, NULL, &vol), 0);
	KUNIT_EXPECT_FALSE(test, vol->ck.unclean);
	KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
	for (i = 0; i < r.n; i++)
		if (r.f[i].sev != REFS_STRICT_INFO)
			printf("        # %s: left: %s %s\n", name,
			       r.f[i].check, r.f[i].text);
	KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0U);
	refs_strict_free(&r);
	KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &now), 0);
	if (!refs_fsck_list_same(&was, &now, 0, why, sizeof(why)))
		printf("        # %s: %s\n", name, why);
	KUNIT_EXPECT_STREQ(test, why, "");
	refs_volume_close(vol);

	/* and back */
	KUNIT_EXPECT_EQ(test, refs_fsck_unrepair(&run), REFS_FSCK_EXIT_OK);
	KUNIT_EXPECT_TRUE(test, same(test, dev, work));
	unlink(undo);
	refs_fsck_list_free(&was);
	refs_fsck_list_free(&now);
	refs_dev_put(work);
}

static void replay_lab(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR"), *log = getenv("REFS_FSCK_OUT");
	unsigned int i;
	FILE *out;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	out = fopen(log ? log : "/dev/null", "a");
	KUNIT_ASSERT_NOT_NULL(test, out);
	setenv("REFS_TEST_FSCK_ALL", "1", 1);
	refs_user_set_log_quiet(true);
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		struct refs_dev *dev;
		char path[512];

		snprintf(path, sizeof(path), "%s/unclean/%s.raw", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		one(test, lab[i], dev, out);
		refs_dev_put(dev);
	}
	refs_user_set_log_quiet(false);
	unsetenv("REFS_TEST_FSCK_ALL");
	fclose(out);
}

/* One bit in the middle of a block, no new checksum */
static void flip(struct kunit *test, struct refs_dev *dev, u64 off)
{
	u8 b;

	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, off, &b, 1), 0);
	b ^= 1;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, off, &b, 1), 0);
}

/*
 * A refusal: asked once (@asked), told why, a report and nothing else: no question,
 * no undo file, no byte written, also with -y
 */
static void refused(struct kunit *test, struct refs_dev *work, bool asked,
		    const char *why)
{
	char *said = NULL;
	size_t len = 0;
	bool ok;
	int k;

	for (k = 0; k < 2; k++) {
		char undo[] = "/tmp/refs-fsck-replay-XXXXXX";
		struct user user = { .replay = 1 };
		struct refs_fsck_run run = {
			.dev = work, .ask = user_ask, .ask_ctx = &user,
			.undo_file = undo, .yes = k,
		};
		u64 bytes = refs_rovl_bytes(work);
		int fd = mkstemp(undo), code;

		KUNIT_ASSERT_TRUE(test, fd >= 0);
		close(fd);
		unlink(undo);
		run.out = open_memstream(&said, &len);
		KUNIT_ASSERT_NOT_NULL(test, run.out);
		code = refs_fsck_repair(&run);
		fclose(run.out);
		KUNIT_EXPECT_EQ(test, code & ~REFS_FSCK_EXIT_LEFT, 0);
		KUNIT_EXPECT_EQ(test, user.replays, asked && !k ? 1U : 0U);
		KUNIT_EXPECT_EQ(test, user.others, 0U);
		KUNIT_EXPECT_NE(test, access(undo, F_OK), 0);
		KUNIT_EXPECT_EQ(test, refs_rovl_bytes(work), bytes);
		ok = !!strstr(said, "That is not possible: ") == asked &&
		     strstr(said, why) && strstr(said, "cannot be repaired: ");
		KUNIT_EXPECT_TRUE(test, ok);
		if (!ok)
			printf("        # said: %s\n", said);
		free(said);
		said = NULL;
	}
}

/* 3.x: both control blocks of the log are bad */
static void replay_refused_log(struct kunit *test)
{
	static const char *const name[] = {
		"exp044_live", "exp045_cut", "exp046_cut",
	};
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i, c;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	setenv("REFS_TEST_FSCK_ALL", "1", 1);
	refs_user_set_log_quiet(true);
	for (i = 0; i < ARRAY_SIZE(name); i++) {
		struct refs_dev *dev, *work;
		struct refs_log_info li;
		struct refs_volume *vol;
		char path[512];

		snprintf(path, sizeof(path), "%s/unclean/%s.raw", dir, name[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT,
						       &work), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(work, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_log_find(vol, &li), 0);
		for (c = 0; c < 2; c++)
			flip(test, work, li.control[c] *
			     vol->vbr.cluster_size + 0x80);
		refs_volume_close(vol);
		refused(test, work, true, "log");
		refs_dev_put(work);
		refs_dev_put(dev);
	}
	refs_user_set_log_quiet(false);
	unsetenv("REFS_TEST_FSCK_ALL");
}

/* A checkpoint of a 1.x image without its clean mark, its checksum right */
static void no_mark(u8 *img, u64 block)
{
	u8 *b = img + block * REFS_V1X_BLOCK_SIZE;
	u8 *ref = b + V1X_CKPT_SELF;

	refs_put_le32(b + REFS_V1X_CKPT_PAYLOAD_OFF, 0);
	refs_put_le32(b + REFS_V1X_CKPT_PAYLOAD_LEN, 0);
	/* it covers the block with its own field zero */
	memset(ref, 0, REFS_V1X_REF_SIZE);
	refs_put_le64(ref + REFS_V1X_REF_DIGEST_OFF,
		      refs_crc64_nvme(b, REFS_V1X_BLOCK_SIZE));
	refs_put_le64(ref, block);
	ref[REFS_V1X_REF_CSUM_TYPE_OFF] = REFS_CSUM_CRC64;
	ref[REFS_V1X_REF_DIGEST_POS_OFF] = 8;
	refs_put_le32(ref + REFS_V1X_REF_DIGEST_LEN_OFF, 8);
}

/*
 * 1.x with an active change journal (FR-051): no clean mark, or only a torn
 * checkpoint, the newer or the older one, which a power cut leaves too
 */
static void replay_refused_v1x(struct kunit *test)
{
	const bool was = refs_wver_test_old;
	u32 k;

	setenv("REFS_TEST_FSCK_ALL", "1", 1);
	refs_user_set_log_quiet(true);
	refs_wver_test_old = true;
	for (k = 0; k < 6; k++) {
		struct refs_dev *dev, *work;
		struct refs_volume *vol;
		u64 bytes, slot[2];
		u8 *img;

		img = rb_v1x_volume(1 + k % 2, RB_V1X_JOURNAL, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		slot[0] = vol->sb.ckpt_lcn[vol->ck.copy];
		slot[1] = vol->sb.ckpt_lcn[1 - vol->ck.copy];
		refs_volume_close(vol);
		if (k / 2 == 2) {
			refs_dev_put(dev);
			no_mark(img, slot[0]);
			no_mark(img, slot[1]);
			KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes,
								 &dev), 0);
		}
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT,
						       &work), 0);
		if (k / 2 < 2)
			flip(test, work, slot[k / 2] * REFS_V1X_BLOCK_SIZE +
			     0x3000);
		refused(test, work, k / 2 == 2, "with an active change journal");
		refs_dev_put(work);
		refs_dev_put(dev);
		refs_free(img);
	}
	refs_wver_test_old = was;
	refs_user_set_log_quiet(false);
	unsetenv("REFS_TEST_FSCK_ALL");
}

/*
 * 3.x volumes shut down cleanly whose newest checkpoint is bad. A fresh
 * volume has the clean mark in both, so there is nothing to replay; the
 * result is clean and has the files of before.
 */
static void replay_newest_bad(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7", "3.14" };
	unsigned int i;

	setenv("REFS_TEST_FSCK_ALL", "1", 1);
	refs_user_set_log_quiet(true);
	for (i = 0; i < ARRAY_SIZE(vers); i++) {
		struct refs_fsck_list was = {}, now = {};
		struct user user = { .replay = 1 };
		struct refs_fsck_run run = {
			.ask = user_ask, .ask_ctx = &user,
		};
		struct refs_strict_report r = {};
		struct refs_fvol f;
		char why[256] = "";
		int code;

		run.out = fopen("/dev/null", "w");
		KUNIT_ASSERT_NOT_NULL(test, run.out);
		fvol_make(test, &f, vers[i]);
		KUNIT_ASSERT_EQ(test, refs_fsck_list_make(f.vol, &was), 0);
		flip(test, f.dev, f.vol->sb.ckpt_lcn[f.vol->ck.copy] *
		     f.vol->vbr.cluster_size + 0x71);
		run.dev = f.dev;
		code = refs_fsck_repair(&run);
		fclose(run.out);
		KUNIT_EXPECT_EQ(test, user.replays, 0U);
		KUNIT_EXPECT_EQ(test, code, REFS_FSCK_EXIT_FIXED);
		fvol_reopen(test, &f);
		KUNIT_EXPECT_FALSE(test, f.vol->ck.unclean);
		KUNIT_EXPECT_TRUE(test, f.vol->ck.other_valid);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(f.vol, &r), 0);
		KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0U);
		refs_strict_free(&r);
		KUNIT_ASSERT_EQ(test, refs_fsck_list_make(f.vol, &now), 0);
		if (!refs_fsck_list_same(&was, &now, 0, why, sizeof(why)))
			printf("        # %s: %s\n", vers[i], why);
		KUNIT_EXPECT_STREQ(test, why, "");
		refs_fsck_list_free(&was);
		refs_fsck_list_free(&now);
		fvol_free(&f);
	}
	refs_user_set_log_quiet(false);
	unsetenv("REFS_TEST_FSCK_ALL");
}

static struct kunit_case refs_fsck_replay_cases[] = {
	KUNIT_CASE(replay_newest_bad),
	KUNIT_CASE(replay_refused_log),
	KUNIT_CASE(replay_refused_v1x),
	KUNIT_CASE(replay_lab),
	{}
};

static struct kunit_suite refs_fsck_replay_suite = {
	.name = "refs_fsck_replay",
	.test_cases = refs_fsck_replay_cases,
};

kunit_test_suite(refs_fsck_replay_suite);
