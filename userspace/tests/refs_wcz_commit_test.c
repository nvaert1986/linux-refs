// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wcz_commit_test.c - one commit that releases compressed clusters and
 * changes a container's state (058 T062): both write the container tables.
 * On a Windows-made volume with compressed files, in memory. Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_strict.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "tests/refs_wstep.h"

#define OP(k, p, ...) { .kind = WS_##k, .path = (p), .seed = "7", .via = -1, \
			##__VA_ARGS__ }

/* more data than two containers hold, so that one gets full */
static const struct ws_op ops[] = {
	OP(CREATE, "/zz-new.bin", .a = 140ULL << 20),
	OP(DELETE, "/data/d60.txt"),
	OP(DELETE, "/rand/r1.bin"),
	OP(COMMIT, "/"),
};

static void wcz_commit(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	struct refs_strict_report r = {};
	struct refs_volume *vol;
	struct refs_dev *base;
	char path[512], msg[256] = "";
	struct ws *s;
	unsigned int i;
	int ret;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	snprintf(path, sizeof(path), "%s/compression/exp056_after.raw", dir);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &base), 0);
	s = calloc(1, sizeof(*s));
	KUNIT_ASSERT_NOT_NULL(test, s);
	/* no commit of its own before the last line */
	KUNIT_ASSERT_EQ(test, ws_start(s, base, 1ULL << 30, msg, sizeof(msg)),
			0);
	for (i = 0; i < ARRAY_SIZE(ops); i++) {
		ret = ws_do(s, &ops[i]);
		if (ret)
			printf("        # operation %u: %d\n", i, ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
	}
	KUNIT_EXPECT_EQ(test, ws_finish(s), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->ov, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	for (i = 0; i < r.n; i++)
		if (r.f[i].sev == REFS_STRICT_ERR)
			printf("        # %s %s\n", r.f[i].check, r.f[i].text);
	KUNIT_EXPECT_EQ(test, r.errors, 0U);
	refs_strict_free(&r);
	refs_volume_close(vol);
	ws_free(s);
	free(s);
	refs_dev_put(base);
}

static struct kunit_case refs_wcz_commit_cases[] = {
	KUNIT_CASE(wcz_commit),
	{}
};

static struct kunit_suite refs_wcz_commit_suite = {
	.name = "refs_wcz_commit",
	.test_cases = refs_wcz_commit_cases,
};

kunit_test_suite(refs_wcz_commit_suite);
