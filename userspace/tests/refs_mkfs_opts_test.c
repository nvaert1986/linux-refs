// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_opts_test.c - the command line of mkfs.refs (spec 040 T001 to
 * T007): every flag alone and combined, every refusal, the hostile
 * argument lists. Userspace only; the data is invented.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_mkfs.h"
#include "refs_wver.h"

static int parse(struct refs_mkfs_opts *o, char *err, size_t errlen, int n,
		 const char *const *args)
{
	const char *argv[32];
	int i;

	argv[0] = "mkfs.refs";

	for (i = 0; i < n; i++)
		argv[1 + i] = args[i];
	return refs_mkfs_opts_parse(n + 1, (char *const *)argv, o, err, errlen);
}

/* the arguments, closed by NULL */
static int parse_list(struct refs_mkfs_opts *o, char *err, size_t errlen, ...)
{
	const char *args[28];
	const char *a;
	va_list ap;
	int n = 0;

	va_start(ap, errlen);
	while (n < 28 && (a = va_arg(ap, const char *)))
		args[n++] = a;
	va_end(ap);
	return parse(o, err, errlen, n, args);
}

#define PARSE(o, err, ...) parse_list(&(o), err, sizeof(err), __VA_ARGS__, NULL)

static void ver_table(struct kunit *test)
{
	size_t n;
	const struct refs_mkfs_ver *t = refs_mkfs_ver_table(&n);

	/* 1.x since spec 059, 3.1 to 3.3 since spec 047, then 040's three */
	KUNIT_ASSERT_EQ(test, n, 8);
	KUNIT_EXPECT_EQ(test, t[0].minor, REFS_WVER_11);
	KUNIT_EXPECT_EQ(test, t[1].minor, REFS_WVER_12);
	t += 2;
	KUNIT_EXPECT_EQ(test, t[0].minor, 1);
	KUNIT_EXPECT_EQ(test, t[1].minor, 2);
	KUNIT_EXPECT_EQ(test, t[2].minor, 3);
	KUNIT_EXPECT_EQ(test, t[3].minor, 4);
	KUNIT_EXPECT_EQ(test, t[4].minor, 7);
	KUNIT_EXPECT_EQ(test, t[5].minor, 14);
	KUNIT_EXPECT_TRUE(test, !strcmp(refs_mkfs_ver_by_minor(1)->oracle,
					"Server 2016"));
	KUNIT_EXPECT_TRUE(test, !strcmp(refs_mkfs_ver_by_minor(3)->oracle,
					"Windows 10 1709"));
	KUNIT_EXPECT_EQ(test, refs_mkfs_ver_find("3.14")->minor, 14);
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_find("3.5"));
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_find("3.7.0"));
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_find("3"));
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_find(""));
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_find(NULL));
	KUNIT_EXPECT_TRUE(test, !strcmp(refs_mkfs_ver_by_minor(7)->oracle, "Server 2022"));
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_by_minor(8));
}

static void basic_and_defaults(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];

	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-V", "3.7", "img"), 0);
	KUNIT_EXPECT_EQ(test, o.minor, 7);
	KUNIT_EXPECT_EQ(test, o.cluster_size, 4096);	/* the default */
	KUNIT_EXPECT_TRUE(test, !strcmp(o.target, "img"));
	KUNIT_EXPECT_EQ(test, o.label_len, 0);
	KUNIT_EXPECT_FALSE(test, o.integrity || o.force || o.dry_run ||
			   o.quiet || o.no_check || o.dev_drive);
	KUNIT_EXPECT_EQ(test, o.sector_size, 0);
	KUNIT_EXPECT_EQ(test, o.min_containers, 0);
}

/* Spec 059 FR-001, FR-002, FR-010: what 1.1 and 1.2 take */
static void v1x_options(struct kunit *test)
{
	static const struct {
		const char *name;
		u32 minor;
		const char *says;
	} c[] = {
		{ "1.1", REFS_WVER_11, "Windows Server 2012;" },
		{ "1.2", REFS_WVER_12, "Windows Server 2012 R2 and Windows 8.1;" },
	};
	struct refs_mkfs_opts o;
	char err[512];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		const char *v = c[i].name;

		/* 64 KiB without -c, wherever -V stands, and with it */
		KUNIT_ASSERT_EQ(test, PARSE(o, err, "-V", v, "img"), 0);
		KUNIT_EXPECT_EQ(test, o.minor, c[i].minor);
		KUNIT_EXPECT_EQ(test, o.cluster_size, 65536);
		KUNIT_ASSERT_EQ(test, PARSE(o, err, "img", "--fs-version", v), 0);
		KUNIT_EXPECT_EQ(test, o.cluster_size, 65536);
		KUNIT_ASSERT_EQ(test, PARSE(o, err, "-c", "65536", "-V", v, "-I",
					    "-L", "VOL1", "--sector-size", "4096",
					    "img"), 0);
		KUNIT_EXPECT_EQ(test, o.cluster_size, 65536);
		KUNIT_EXPECT_TRUE(test, o.integrity && o.label_len == 4 &&
				  o.sector_size == 4096);
		/* 4096 is refused, with the reason */
		KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", v, "-c", "4096", "img"),
				REFS_MKFS_EXIT_USAGE);
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, "64 KiB clusters only"));
		KUNIT_EXPECT_EQ(test, PARSE(o, err, "-c4096", "-V", v, "img"),
				REFS_MKFS_EXIT_USAGE);
		KUNIT_EXPECT_NE(test, PARSE(o, err, "-V", v, "--dev-drive", "img"),
				0);
		KUNIT_EXPECT_NE(test, PARSE(o, err, "-V", v, "--oracle", "2025",
					    "img"), 0);
		KUNIT_EXPECT_NOT_NULL(test, strstr(refs_mkfs_note(c[i].minor),
						   c[i].says));
		/* 512 MiB, 8 times 64 MiB (F-WR-088) */
		KUNIT_EXPECT_EQ(test, refs_mkfs_min_cont(c[i].minor), 8);
		KUNIT_EXPECT_FALSE(test, refs_mkfs_is_old(c[i].minor));
	}
	/* 3.x: as before */
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-V", "3.1", "img"), 0);
	KUNIT_EXPECT_EQ(test, o.cluster_size, 4096);
	KUNIT_EXPECT_NULL(test, refs_mkfs_note(1));
	KUNIT_EXPECT_NULL(test, refs_mkfs_note(14));
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_find("1.0"));
	KUNIT_EXPECT_NULL(test, refs_mkfs_ver_find("1.3"));
}

/* A 1.x volume gets the layout of 1.x, and -n shows it */
static void v1x_layout_made(struct kunit *test)
{
	struct refs_mkfs_in in = {
		.minor = REFS_WVER_12, .target_bytes = 1ULL << 30,
		.cluster_size = 65536, .sector_size = 512,
	};
	struct refs_mkfs_layout l;
	char text[4096];

	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_EXPECT_NOT_NULL(test, l.v1x);
	KUNIT_EXPECT_EQ(test, l.volume_bytes, 1ULL << 30);
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_text(&l, text, sizeof(text)), 0);
	KUNIT_EXPECT_NOT_NULL(test, strstr(text, "version 1.2\n"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(text, "checkpoints 0x2af 0x1ed8\n"));
	refs_mkfs_layout_free(&l);
	KUNIT_EXPECT_NULL(test, l.v1x);

	in.target_bytes = 448ULL << 20;
	KUNIT_EXPECT_NE(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_MIN);
	KUNIT_EXPECT_NULL(test, l.v1x);
}

/* The long form of -V, for mkfs -t refs (the wrapper keeps -V) */
static void fs_version_long(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[256];

	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--fs-version", "3.14", "img"), 0);
	KUNIT_EXPECT_EQ(test, o.minor, 14);
	KUNIT_EXPECT_NE(test, PARSE(o, err, "--fs-version", "3.5", "img"), 0);
}

static void every_flag(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];

	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-V3.4", "-I", "-f", "-n", "-q",
				    "--no-check", "-c", "65536", "--size",
				    "4G", "--sector-size", "4096", "-L",
				    "VOL1", "img"), 0);
	KUNIT_EXPECT_EQ(test, o.minor, 4);
	KUNIT_EXPECT_TRUE(test, o.integrity && o.force && o.dry_run &&
			  o.quiet && o.no_check);
	KUNIT_EXPECT_EQ(test, o.cluster_size, 65536);
	KUNIT_EXPECT_TRUE(test, o.have_size);
	KUNIT_EXPECT_EQ(test, o.size, 4ULL << 30);
	KUNIT_EXPECT_EQ(test, o.sector_size, 4096);
	KUNIT_EXPECT_EQ(test, o.label_len, 4);
	KUNIT_EXPECT_EQ(test, o.label[0], 'V');
	KUNIT_EXPECT_EQ(test, o.label[1], 0);
	/* combined short flags and long options with = */
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-fnq", "--size=1048576", "-V",
				    "3.14", "--", "-img"), 0);
	KUNIT_EXPECT_TRUE(test, o.force && o.dry_run && o.quiet);
	KUNIT_EXPECT_EQ(test, o.size, 1048576);
	KUNIT_EXPECT_TRUE(test, !strcmp(o.target, "-img"));
}

static void missing_version_lists_all(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];

	KUNIT_EXPECT_EQ(test, PARSE(o, err, "img"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "-V is required"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "3.4"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "3.7"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "3.14"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "Server 2019"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "Server 2022"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "Server 2025"));
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.5", "img"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "unknown version '3.5'"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "3.14"));
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7.0", "img"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "7", "img"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7"), REFS_MKFS_EXIT_USAGE);
	/* --help and --version need neither */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--help"), 0);
	KUNIT_EXPECT_TRUE(test, o.help);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--version"), 0);
	KUNIT_EXPECT_TRUE(test, o.version && !o.help);
}

static void dev_drive_and_oracle(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];

	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--dev-drive", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "3.14"));
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.4", "--oracle", "2025",
				    "i"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.14", "i"), 0);
	KUNIT_EXPECT_EQ(test, o.oracle, REFS_MKFS_ORACLE_2025);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(14, o.oracle, o.dev_drive),
			0x2682);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.14", "--oracle", "win11",
				    "i"), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(14, o.oracle, o.dev_drive),
			0x682);
	/* the Dev Drive implies win11 */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.14", "--dev-drive", "i"), 0);
	KUNIT_EXPECT_EQ(test, o.oracle, REFS_MKFS_ORACLE_WIN11);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(14, o.oracle, o.dev_drive),
			0x6C2);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.14", "--dev-drive",
				    "--oracle", "win11", "i"), 0);
	/* never observed */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.14", "--dev-drive",
				    "--oracle", "2025", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.14", "--oracle", "2019",
				    "i"), REFS_MKFS_EXIT_USAGE);
}

static void label_rules(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512], l32[64], l33[64];

	memset(l32, 'a', 32);
	l32[32] = 0;
	memset(l33, 'a', 33);
	l33[33] = 0;
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L", "", "i"), 0);
	KUNIT_EXPECT_EQ(test, o.label_len, 0);
	/* 7 characters are 14 bytes (F-WR-072) */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L", "LABVOL1", "i"), 0);
	KUNIT_EXPECT_EQ(test, o.label_len * 2, 14);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L", l32, "i"), 0);
	KUNIT_EXPECT_EQ(test, o.label_len, 32);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L", l33, "i"),
			REFS_MKFS_EXIT_USAGE);
	/* invalid UTF-8 */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L", "\xff\xfe", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "UTF-8"));
	/* a surrogate pair is two code units */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L", "\xf0\x9f\x98\x80",
				    "i"), 0);
	KUNIT_EXPECT_EQ(test, o.label_len, 2);
	/* 32 pairs are 64 units: too long */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L",
				    "\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80"
				    "\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80"
				    "\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80"
				    "\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80\xf0\x9f\x98\x80"
				    "\xf0\x9f\x98\x80", "i"), REFS_MKFS_EXIT_USAGE);
}

static void cluster_and_sector(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];

	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-c", "512", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-c", "8192", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-c", "4096x", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-c", "65536", "i"), 0);
	KUNIT_EXPECT_EQ(test, o.cluster_size, 65536);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--sector-size", "1024",
				    "i"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--sector-size", "-1",
				    "i"), REFS_MKFS_EXIT_USAGE);
}

static void size_forms(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];

	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "2T", "i"), 0);
	KUNIT_EXPECT_EQ(test, o.size, 2ULL << 40);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "0", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "-5", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "5X", "i"),
			REFS_MKFS_EXIT_USAGE);
	/* 2^64 / 2^40 overflows */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "17000000T",
				    "i"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size",
				    "99999999999999999999999", "i"),
			REFS_MKFS_EXIT_USAGE);
}

/* Numbers: decimal only, a digit first (review E (11)) */
static void number_forms(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];

	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "2147483648",
				    "i"), 0);
	KUNIT_EXPECT_EQ(test, o.size, 2147483648ULL);
	/* a leading 0 is decimal, not octal */
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "010G", "i"),
			0);
	KUNIT_EXPECT_EQ(test, o.size, 10ULL << 30);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "0x80000000",
				    "i"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", " 2G", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--size", "\t2G", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-c", "+4096", "i"),
			REFS_MKFS_EXIT_USAGE);
}

static void hidden_options(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];
	const char *help = refs_mkfs_help();

	KUNIT_EXPECT_NULL(test, strstr(help, "--seed"));
	KUNIT_EXPECT_NULL(test, strstr(help, "--time"));
	KUNIT_EXPECT_NULL(test, strstr(help, "--min-containers"));
	KUNIT_EXPECT_NULL(test, strstr(refs_mkfs_usage(), "--seed"));
	/* a shipped build (not the test build) does not know them at all */
	refs_mkfs_testvals_disable();
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--seed", "42", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--time", "1", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--min-containers", "3",
				    "i"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "unknown option"));
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-V", "3.7", "--seed", "42",
				    "--time", "133000000000000000",
				    "--min-containers", "15", "i"), 0);
	KUNIT_EXPECT_TRUE(test, o.have_seed && o.have_time);
	KUNIT_EXPECT_EQ(test, o.seed, 42);
	KUNIT_EXPECT_EQ(test, o.filetime, 133000000000000000ULL);
	KUNIT_EXPECT_EQ(test, o.min_containers, 15);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--min-containers",
				    "0", "i"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "--seed", "x", "i"),
			REFS_MKFS_EXIT_USAGE);
	refs_mkfs_testvals_disable();
}

static void hostile_arguments(struct kunit *test)
{
	struct refs_mkfs_opts o;
	char err[512];
	char big[4096];

	memset(big, 'x', sizeof(big) - 1);
	big[sizeof(big) - 1] = 0;
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "a", "b"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-V", "3.4", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--size"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--no-such", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-Z", "i"), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--no-check=1", "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", big, "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-V", "3.7", "-L", big, "i"),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-"), REFS_MKFS_EXIT_USAGE);
	/* the error buffer may be tiny or absent */
	KUNIT_EXPECT_EQ(test, refs_mkfs_opts_parse(1, (char *const[]){ "x", NULL },
						   &o, NULL, 0),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, parse(&o, err, 3, 1, (const char *[]){ "-V" }),
			REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, strlen(err) < 3, true);
}

static struct kunit_case refs_mkfs_opts_test_cases[] = {
	KUNIT_CASE(ver_table),
	KUNIT_CASE(basic_and_defaults),
	KUNIT_CASE(v1x_options),
	KUNIT_CASE(v1x_layout_made),
	KUNIT_CASE(fs_version_long),
	KUNIT_CASE(every_flag),
	KUNIT_CASE(missing_version_lists_all),
	KUNIT_CASE(dev_drive_and_oracle),
	KUNIT_CASE(label_rules),
	KUNIT_CASE(cluster_and_sector),
	KUNIT_CASE(size_forms),
	KUNIT_CASE(number_forms),
	KUNIT_CASE(hidden_options),
	KUNIT_CASE(hostile_arguments),
	{}
};

static struct kunit_suite refs_mkfs_opts_test_suite = {
	.name = "refs_mkfs_opts",
	.test_cases = refs_mkfs_opts_test_cases,
};

kunit_test_suite(refs_mkfs_opts_test_suite);
