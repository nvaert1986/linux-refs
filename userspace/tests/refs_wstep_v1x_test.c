// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wstep_v1x_test.c - KUnit-style tests of the step executor on ReFS
 * 1.1 and 1.2 (spec 057 T012): the errno of every refusal of FR-033, FR-034
 * and FR-042 to FR-044, which tests/lab/w20/step.py foretells, nothing
 * changed by them, and paths in another case. Userspace only, in memory, on
 * the builder's volumes.
 */
#include <stdio.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_user.h"
#include "refs_wver.h"
#include "tests/refs_build.h"
#include "tests/refs_wstep.h"

/* U+01F7 and U+01BF, one of the 113 pairs (F-V1X-042) */
#define WYNN_UP		"\xC7\xB7"
#define WYNN_LOW	"\xC6\xBF"

struct line {
	struct ws_op op;
	int ret11;
	int ret12;
};

#define OP(k, p, ...) { .kind = WS_##k, .path = (p), .seed = "1", .via = -1, \
			##__VA_ARGS__ }

/*
 * What the rules allow and the writer may not have yet (named streams of 1.2
 * before slice 6): EOPNOTSUPP or this and the result by the rules. The
 * builder's volumes are smaller than what is held back (F-V1X-058), so no
 * line asks for data; tests/lab/wfuzz/test_wfuzz.py has those on volumes
 * Windows made
 */
#define LATER 1000

static const struct line lines[] = {
	{ OP(MKDIR, "/w"), 0, 0 },
	{ OP(MKDIR, "/W/Dir"), 0, 0 },
	{ OP(MKDIR, "/w/dIR/in"), 0, 0 },
	{ OP(CREATE, "/w/dir/File", .a = 0), 0, 0 },
	/* one name, whatever its case */
	{ OP(MKDIR, "/w/DIR"), -EEXIST, -EEXIST },
	{ OP(CREATE, "/w/dir/FILE", .a = 1), -EEXIST, -EEXIST },
	{ OP(SETTIME, "/W/DIR/fILE", .a = 1000, .b = 2000), 0, 0 },
	/* a folder into itself, a name onto a folder above it */
	{ OP(RENAME, "/w/dir", .dst = "/W/DIR/IN/x"), -EINVAL, -EINVAL },
	{ OP(RENAME, "/w/dir", .dst = "/W/dir/x"), -EINVAL, -EINVAL },
	{ OP(RENAME, "/w/dir/file", .dst = "/W/DIR"), -ENOTEMPTY, -ENOTEMPTY },
	{ OP(RENAME, "/w/dir/in", .dst = "/W"), -ENOTEMPTY, -ENOTEMPTY },
	{ OP(RENAME, "/w/dirx", .dst = "/w/dirx/y"), -ENOENT, -ENOENT },
	/* FR-033 */
	{ OP(LINK, "/w/dir/file", .dst = "/w/l"), -EPERM, -EPERM },
	/* FR-034 (the builder's upcase table does not know the pairs) */
	{ OP(CREATE, "/w/a" WYNN_UP, .a = 0), 0, 0 },
	{ OP(MKDIR, "/w/c" WYNN_LOW), 0, -EINVAL },
	{ OP(RENAME, "/w/dir/file", .dst = "/w/b" WYNN_LOW), 0, -EINVAL },
	{ OP(RENAME, "/w/B" WYNN_LOW, .dst = "/w/dir/file"), 0, -ENOENT },
	/* FR-042 */
	{ OP(XSET, "/w/dir/file", .stream = "s", .a = 0), -EOPNOTSUPP, LATER },
	/* FR-043 */
	{ OP(ATTRIB, "/w/dir/file", .a = 0x80000), -EINVAL, -EINVAL },
	{ OP(ATTRIB, "/w/dir", .a = 0x100000), -EINVAL, -EINVAL },
	{ OP(ATTRIB, "/w/dir/file", .a = 0x22), 0, 0 },
	/* FR-044 */
	{ OP(EASET, "/w/dir/file", .stream = "LAB", .a = 0),
	  -EOPNOTSUPP, -EOPNOTSUPP },
	{ OP(EADEL, "/w/dir/file", .stream = "LAB"), -EOPNOTSUPP, -EOPNOTSUPP },
	{ OP(RPDEL, "/w/dir/file"), -EOPNOTSUPP, -EOPNOTSUPP },
	{ OP(SYMLINK, "/w/s"), -EOPNOTSUPP, -EOPNOTSUPP },
	{ OP(MKNOD, "/w/s"), -EOPNOTSUPP, -EOPNOTSUPP },
	{ OP(SLINK, "/w/s", .dst = "file"), -EOPNOTSUPP, -EOPNOTSUPP },
	/* and the folder is as it was */
	/* a held file is found by its handle after a rename in other case */
	{ { .kind = WS_HOLD, .path = "/W/dir/FILE", .via = 0 }, 0, 0 },
	{ OP(RENAME, "/w/DIR/File", .dst = "/w/held"), 0, 0 },
	{ { .kind = WS_TRUNC, .path = "/w/held", .via = 0, .a = 0 }, 0, 0 },
	{ OP(RENAME, "/w/HELD", .dst = "/w/dir/file"), 0, 0 },
	{ { .kind = WS_CLOSE, .via = 0 }, 0, 0 },
	{ OP(DELETE, "/w/dir/file"), 0, 0 },
	{ OP(RMDIR, "/w/dir/in"), 0, 0 },
	{ OP(RMDIR, "/w/dir"), 0, 0 },
};

static void wstep_v1x_errno(struct kunit *test)
{
	struct refs_dev *base;
	char msg[128] = "";
	struct ws_check c;
	u64 bytes, fp;
	u8 minor, *img;
	struct ws s;
	int ret, want;
	u32 i;

	refs_wver_test_old = true;
	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_OK, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &base), 0);
		refs_free(img);
		memset(&s, 0, sizeof(s));
		KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)),
				0);
		for (i = 0; i < ARRAY_SIZE(lines); i++) {
			want = minor == 1 ? lines[i].ret11 : lines[i].ret12;
			fp = ws_fingerprint(&s);
			ret = ws_do(&s, &lines[i].op);
			if (want > 0 && ret == -EOPNOTSUPP)
				want = ret;
			else if (want > 0)
				want -= LATER;
			KUNIT_EXPECT_EQ_MSG(test, ret, want, "1.%u line %u %s",
					    minor, i, lines[i].op.path);
			if (ret)
				KUNIT_EXPECT_EQ_MSG(test, ws_fingerprint(&s), fp,
						    "1.%u line %u: changed",
						    minor, i);
		}
		KUNIT_EXPECT_EQ(test, ws_finish(&s), 0);
		KUNIT_EXPECT_EQ(test, ws_check_dev(s.ov, NULL, true, &c), 0);
		KUNIT_EXPECT_STREQ(test, c.first, "");
		KUNIT_EXPECT_EQ(test, c.errors, 0U);
		ws_free(&s);
		refs_dev_put(base);
	}
	refs_wver_test_old = false;
}

static struct kunit_case refs_wstep_v1x_test_cases[] = {
	KUNIT_CASE(wstep_v1x_errno),
	{}
};

static struct kunit_suite refs_wstep_v1x_test_suite = {
	.name = "refs_wstep_v1x",
	.test_cases = refs_wstep_v1x_test_cases,
};

kunit_test_suite(refs_wstep_v1x_test_suite);
