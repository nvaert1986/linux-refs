// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wroom_test.c - a change for which the open transaction commits first
 * to make room (037 FR-015), and that commit fails: the mount stops writing,
 * so the answer is an I/O error. "No space" would send the user looking for
 * files to delete while the changes since the last commit are gone and the
 * mount is read-only. On every version the writer knows, for every device
 * event of that commit. The executor, refs-fuse and the kernel ask the same
 * way and share the answer, refs_wsess_no_room(). And a volume filled with file
 * data in every way: each change that does not fit is refused before it begins
 * (spec 060 D: on 3.1 to 3.3 it failed inside, which stopped the writer).
 * Userspace only.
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
	const char *const argv[] = { "mkfs.refs", "-q", "-V", ver, "-c",
				     ver[0] == '1' ? "65536" : "4096",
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

/* The ways file data grows */
enum fill_way {
	FILL_SIZE,		/* truncate up */
	FILL_FALLOC,
	FILL_WRITE,		/* new files with data */
	FILL_FAR,		/* a write far past the end */
	FILL_STREAM,		/* a named stream */
	FILL_WAYS
};

static int fill_step(struct ws *s, enum fill_way way, u64 size, u64 step,
		     u32 n)
{
	char path[32];
	struct ws_op op = { .path = "/fill", .seed = "7", .via = -1,
			    .a = size + step };

	switch (way) {
	case FILL_SIZE:
		op.kind = WS_TRUNC;
		break;
	case FILL_FALLOC:
		op.kind = WS_FALLOC;
		break;
	case FILL_FAR:
		op.kind = WS_WRITE;
		op.a = size + step - 1;
		op.b = 1;
		break;
	case FILL_STREAM:
		op.kind = WS_XSET;
		op.stream = "side";
		op.a = step;
		snprintf(path, sizeof(path), "/s%05u", n);
		op.path = path;
		if (run(s, WS_CREATE, path, 0))
			return -ENOSPC;
		break;
	default:
		op.kind = WS_CREATE;
		op.a = step;
		snprintf(path, sizeof(path), "/w%05u", n);
		op.path = path;
	}
	return ws_do(s, &op);
}

/*
 * Every step first asks for too much, then for less, down to one cluster; the
 * last 16 MiB in the way @way
 */
static void fill_up(struct kunit *test, struct refs_dev *dev, const char *ver,
		    enum fill_way way)
{
	struct ws *s = calloc(1, sizeof(*s));
	u64 size = 0, step, cs;
	char msg[256] = "";
	u32 n = 0, no = 0;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, s);
	KUNIT_ASSERT_EQ(test, ws_start(s, dev, 0, msg, sizeof(msg)), 0);
	cs = s->w.vol->vbr.cluster_size;
	KUNIT_ASSERT_EQ(test, run(s, WS_CREATE, "/fill", 0), 0);
	KUNIT_ASSERT_EQ(test, run(s, WS_CREATE, "/kept-name", 3 * cs), 0);
	for (step = 1ULL << 30; step >= cs; step /= 2) {
		enum fill_way w = step < 16U << 20 ? way :
				  way == FILL_FALLOC ? way : FILL_SIZE;

		do {
			ret = fill_step(s, w, size, step, n++);
			/* a named stream has a limit of its own */
			if (w == FILL_STREAM && ret == -E2BIG)
				break;
			KUNIT_EXPECT_EQ_MSG(test, ret, ret ? -ENOSPC : 0,
					    "%s way %u, %llu more", ver,
					    way, (unsigned long long)step);
			KUNIT_ASSERT_FALSE(test, s->w.poisoned);
			no += !!ret;
			if (!ret && w <= FILL_FALLOC)
				size += step;
			else if (!ret && w == FILL_FAR)
				size += step;
		} while (!ret && n < 5000);
	}
	KUNIT_EXPECT_GT(test, no, 5);
	KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
	/* full of data, not stopped: less data, and more again */
	ret = run(s, WS_MKDIR, "/folder", 0);
	KUNIT_EXPECT_EQ(test, ret, ret ? -ENOSPC : 0);
	KUNIT_EXPECT_EQ(test, run(s, WS_DELETE, "/fill", 0), 0);
	KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
	/* the freed clusters come back once a later checkpoint is durable */
	KUNIT_EXPECT_EQ(test, run(s, WS_DELETE, "/kept-name", 0), 0);
	KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
	/* many streams fill the one container 3.1 to 3.3 have for pages */
	ret = run(s, WS_CREATE, "/after", 1 << 20);
	KUNIT_EXPECT_EQ(test, ret, s->w.meta_full ? -ENOSPC : 0);
	KUNIT_EXPECT_EQ(test, ws_commit(s), 0);
	KUNIT_EXPECT_EQ(test, there(test, s, "after"), !ret);
	ws_free(s);
	free(s);
}

static void wroom_data(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.2", "3.3", "3.4", "3.7",
					    "3.14", "1.1", "1.2" };
	u32 i, way;

	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(vers); i++) {
		struct refs_dev *dev = mkvol(test, vers[i]);

		/* no fact covers named streams on 1.x */
		for (way = 0; way < FILL_WAYS; way++)
			if (vers[i][0] != '1' || way != FILL_STREAM)
				fill_up(test, dev, vers[i], way);
		refs_dev_put(dev);
	}
	refs_wver_test_old = false;
}

static struct kunit_case refs_wroom_test_cases[] = {
	KUNIT_CASE(wroom_data),
	KUNIT_CASE(wroom_commit_fails),
	KUNIT_CASE(wroom_commit_fails_v1x),
	{}
};

static struct kunit_suite refs_wroom_test_suite = {
	.name = "refs_wroom",
	.test_cases = refs_wroom_test_cases,
};

kunit_test_suite(refs_wroom_test_suite);
