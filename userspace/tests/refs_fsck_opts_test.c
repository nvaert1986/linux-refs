// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_opts_test.c - the command line of fsck.refs (spec 058 T003).
 * Userspace only.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_fsck.h"

static int parse(struct refs_fsck_opts *o, char *err, size_t errlen, ...)
{
	const char *argv[16] = { "fsck.refs" };
	const char *a;
	va_list ap;
	int n = 1;

	va_start(ap, errlen);
	while (n < 15 && (a = va_arg(ap, const char *)))
		argv[n++] = a;
	va_end(ap);
	return refs_fsck_opts_parse(n, (char *const *)argv, o, err, errlen);
}

#define PARSE(...) parse(&o, err, sizeof(err), __VA_ARGS__, NULL)
#define OK(...) KUNIT_EXPECT_EQ(test, PARSE(__VA_ARGS__), 0)
#define BAD(...) do {							\
	KUNIT_EXPECT_EQ(test, PARSE(__VA_ARGS__), REFS_FSCK_EXIT_USAGE);	\
	KUNIT_EXPECT_NE(test, err[0], 0);				\
} while (0)

/* FR-001: without an option nothing is ever written */
static void opts_report(struct kunit *test)
{
	struct refs_fsck_opts o;
	char err[256];

	OK("disk.img");
	KUNIT_EXPECT_EQ(test, o.mode, REFS_FSCK_REPORT);
	KUNIT_EXPECT_TRUE(test, !strcmp(o.target, "disk.img"));
	KUNIT_EXPECT_FALSE(test, o.yes);
	OK("-nq", "disk.img");
	KUNIT_EXPECT_EQ(test, o.mode, REFS_FSCK_REPORT);
	KUNIT_EXPECT_TRUE(test, o.quiet);
	OK("--partition", "2", "disk.img");
	KUNIT_EXPECT_EQ(test, o.partition, 2);
	OK("--partition=3", "--", "-odd-name");
	KUNIT_EXPECT_EQ(test, o.partition, 3);
	KUNIT_EXPECT_TRUE(test, !strcmp(o.target, "-odd-name"));
}

/* FR-002, FR-041: a repair needs its undo file or the word that it does not */
static void opts_repair(struct kunit *test)
{
	struct refs_fsck_opts o;
	char err[256];

	OK("--repair", "--undo-file", "u.bin", "disk.img");
	KUNIT_EXPECT_EQ(test, o.mode, REFS_FSCK_REPAIR);
	KUNIT_EXPECT_FALSE(test, o.yes);
	KUNIT_EXPECT_TRUE(test, !strcmp(o.undo_file, "u.bin"));
	OK("-y", "--undo-file=u.bin", "disk.img");
	KUNIT_EXPECT_EQ(test, o.mode, REFS_FSCK_REPAIR);
	KUNIT_EXPECT_TRUE(test, o.yes);
	OK("-y", "--no-undo", "disk.img");
	KUNIT_EXPECT_TRUE(test, o.no_undo);
	KUNIT_EXPECT_TRUE(test, !o.undo_file);
	BAD("--repair", "disk.img");
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "--undo-file"));
	BAD("-y", "disk.img");
	BAD("-y", "--no-undo", "--undo-file", "u.bin", "disk.img");
	BAD("--undo-file", "u.bin", "disk.img");
	BAD("--no-undo", "disk.img");
	BAD("-n", "-y", "--no-undo", "disk.img");
}

/* FR-003: what fsck(8) passes at boot never repairs */
static void opts_boot(struct kunit *test)
{
	struct refs_fsck_opts o;
	char err[256];

	OK("-a", "/dev/example");
	KUNIT_EXPECT_EQ(test, o.mode, REFS_FSCK_BOOT);
	OK("-p", "/dev/example");
	KUNIT_EXPECT_EQ(test, o.mode, REFS_FSCK_BOOT);
	BAD("-a", "-y", "--no-undo", "/dev/example");
	BAD("-pn", "/dev/example");
}

static void opts_undo(struct kunit *test)
{
	struct refs_fsck_opts o;
	char err[256];

	OK("--undo", "u.bin", "disk.img");
	KUNIT_EXPECT_EQ(test, o.mode, REFS_FSCK_UNDO);
	KUNIT_EXPECT_TRUE(test, !strcmp(o.undo_file, "u.bin"));
	BAD("--undo", "u.bin", "--repair", "disk.img");
	BAD("--undo=", "disk.img");
	BAD("--undo", "a", "--undo", "b", "disk.img");
	BAD("disk.img", "--undo");
}

static void opts_wrong(struct kunit *test)
{
	struct refs_fsck_opts o;
	char err[256];

	KUNIT_EXPECT_EQ(test, parse(&o, err, sizeof(err), NULL),
			REFS_FSCK_EXIT_USAGE);
	BAD("a.img", "b.img");
	BAD("");
	BAD("-x", "disk.img");
	BAD("--fix", "disk.img");
	BAD("--partition", "0", "disk.img");
	BAD("--partition", "-1", "disk.img");
	BAD("--partition", "2x", "disk.img");
	BAD("--partition", "99999999999999999999", "disk.img");
	/* no message buffer is no crash */
	KUNIT_EXPECT_EQ(test, parse(&o, NULL, 0, "-x", NULL),
			REFS_FSCK_EXIT_USAGE);
}

/* --help and --version need no device, and list every option */
static void opts_help(struct kunit *test)
{
	static const char *const all[] = {
		"-n", "--repair", "-y", "--undo-file", "--no-undo", "--undo ",
		"-a", "-p", "--quiet", "--partition", "--help", "--version",
	};
	struct refs_fsck_opts o;
	char err[256];
	size_t i;

	OK("-h");
	KUNIT_EXPECT_TRUE(test, o.help);
	OK("--version");
	KUNIT_EXPECT_TRUE(test, o.version);
	for (i = 0; i < ARRAY_SIZE(all); i++)
		KUNIT_EXPECT_NOT_NULL(test, strstr(refs_fsck_help(), all[i]));
	KUNIT_EXPECT_NOT_NULL(test, strstr(refs_fsck_usage(), "--undo-file"));
}

static struct kunit_case refs_fsck_opts_cases[] = {
	KUNIT_CASE(opts_report),
	KUNIT_CASE(opts_repair),
	KUNIT_CASE(opts_boot),
	KUNIT_CASE(opts_undo),
	KUNIT_CASE(opts_wrong),
	KUNIT_CASE(opts_help),
	{}
};

static struct kunit_suite refs_fsck_opts_suite = {
	.name = "refs_fsck_opts",
	.test_cases = refs_fsck_opts_cases,
};

kunit_test_suite(refs_fsck_opts_suite);
