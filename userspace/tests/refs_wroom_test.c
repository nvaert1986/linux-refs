// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wroom_test.c - a change for which the open transaction commits first
 * to make room (037 FR-015), and that commit fails: the mount stops writing,
 * so the answer is an I/O error. "No space" would send the user looking for
 * files to delete while the changes since the last commit are gone and the
 * mount is read-only. On every version the writer knows, for every device
 * event of that commit. The executor, refs-fuse and the kernel ask the same
 * way and share the answer, refs_wsess_no_room(). Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_mkfs.h"
#include "refs_user.h"
#include "refs_wver.h"
#include "tests/refs_build.h"
#include "tests/refs_wstep.h"

/* More than any of the volumes has, less than the file system's limit */
#define TOO_MUCH	(4096ULL << 30)

/* A new 3.x volume, unlinked at once: the device keeps it open */
static struct refs_dev *mkvol(struct kunit *test, const char *ver)
{
	char path[512], err[512] = "";
	const char *const argv[] = { "mkfs.refs", "-q", "-V", ver, "-c", "4096",
				     "--size", "2080374784", path, NULL };
	struct refs_mkfs_layout l;
	struct refs_mkfs_target t;
	struct refs_mkfs_opts o;
	struct refs_dev *dev = NULL;
	struct refs_mkfs_in in;
	int fd;

	snprintf(path, sizeof(path), "%s/wroom-XXXXXX",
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

static struct refs_dev *mkvol1(struct kunit *test, u8 minor)
{
	struct refs_dev *dev = NULL;
	u64 bytes;
	u8 *img = rb_v1x_volume(minor, RB_V1X_OK, &bytes);

	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev), 0);
	refs_free(img);
	return dev;
}

static int run(struct ws *s, enum ws_kind kind, const char *path, u64 a)
{
	struct ws_op op = { .kind = kind, .path = path, .a = a, .seed = "1",
			    .via = -1 };

	return ws_do(s, &op);
}

/* Is @path on the volume as it is on the device now? */
static bool there(struct kunit *test, struct ws *s, const char *name)
{
	struct refs_dev *view;
	struct ws_check c;
	char *text = NULL;
	size_t len = 0;
	FILE *f = open_memstream(&text, &len);
	bool ret;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &view), 0);
	ws_check_dev(view, f, true, &c);
	fclose(f);
	KUNIT_EXPECT_TRUE(test, c.opened);
	KUNIT_EXPECT_EQ_MSG(test, c.errors, 0, "%s", c.first);
	KUNIT_EXPECT_EQ_MSG(test, c.read_errors, 0, "%s", c.first);
	ret = strstr(text, name);
	refs_dev_put(view);
	free(text);
	return ret;
}

/*
 * Event @k of the commit that is to make room fails (0: none does). Returns
 * the number of its events.
 */
static u32 full_at(struct kunit *test, struct refs_dev *dev, const char *ver,
		   u32 k)
{
	struct ws *s = calloc(1, sizeof(*s));
	char msg[256] = "";
	u32 n, commits;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, s);
	ret = ws_start(s, dev, 0, msg, sizeof(msg));
	KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s: %s", ver, msg);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, run(s, WS_CREATE, "/kept-name", 0), 0);
	KUNIT_ASSERT_EQ(test, ws_commit(s), 0);
	KUNIT_ASSERT_EQ(test, run(s, WS_CREATE, "/open-name", 0), 0);
	KUNIT_ASSERT_TRUE(test, s->w.changed);
	n = refs_wdev_nevents(s->rec);
	commits = s->w.commits;
	if (k)
		refs_wdev_fail_at(s->rec, n + k - 1);
	ret = run(s, WS_TRUNC, "/kept-name", TOO_MUCH);
	if (!k) {
		KUNIT_EXPECT_EQ_MSG(test, ret, -ENOSPC, "%s", ver);
		KUNIT_EXPECT_EQ(test, s->w.commits, commits + 1);
		KUNIT_EXPECT_FALSE(test, s->w.poisoned);
		/* full, but not stopped: the next small change is made */
		KUNIT_EXPECT_EQ(test, run(s, WS_CREATE, "/next-name", 0), 0);
	} else {
		KUNIT_EXPECT_EQ_MSG(test, ret, -EIO, "%s: event %u", ver, k);
		KUNIT_EXPECT_TRUE(test, s->w.poisoned);
		KUNIT_EXPECT_EQ(test, run(s, WS_CREATE, "/next-name", 0),
				-EROFS);
	}
	n = refs_wdev_nevents(s->rec) - n;
	/* what the last good commit had is there, whatever came after it */
	KUNIT_EXPECT_TRUE(test, there(test, s, "kept-name"));
	if (!k)
		KUNIT_EXPECT_TRUE(test, there(test, s, "open-name"));
	ws_free(s);
	free(s);
	return n;
}

static void full(struct kunit *test, struct refs_dev *dev, const char *ver)
{
	u32 k, n = full_at(test, dev, ver, 0);

	KUNIT_EXPECT_GT(test, n, 3);
	for (k = 1; k <= n; k++)
		full_at(test, dev, ver, k);
	refs_dev_put(dev);
}

static void wroom_commit_fails(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.4", "3.7", "3.14" };
	u32 i;

	for (i = 0; i < ARRAY_SIZE(vers); i++)
		full(test, mkvol(test, vers[i]), vers[i]);
}

static void wroom_commit_fails_v1x(struct kunit *test)
{
	refs_wver_test_old = true;
	full(test, mkvol1(test, 1), "1.1");
	full(test, mkvol1(test, 2), "1.2");
	refs_wver_test_old = false;
}

static struct kunit_case refs_wroom_test_cases[] = {
	KUNIT_CASE(wroom_commit_fails),
	KUNIT_CASE(wroom_commit_fails_v1x),
	{}
};

static struct kunit_suite refs_wroom_test_suite = {
	.name = "refs_wroom",
	.test_cases = refs_wroom_test_cases,
};

kunit_test_suite(refs_wroom_test_suite);
