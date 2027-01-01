// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_opt.c - the command line of mkfs.refs (spec 040 part A,
 * FR-001, FR-002, FR-004, FR-018). refs_mkfs_opts_parse() is pure: no I/O,
 * no globals (no getopt), allocation never beyond the argument lengths, so
 * the unit tests and the fuzzer call it directly.
 *
 * Choices that are not format facts or spec text:
 *  - the label limit of 32 UTF-16 code units (F-WR-072 states 14 bytes for
 *    7 characters only); a longer label is refused (plan block A);
 *  - --dev-drive implies --oracle win11; --dev-drive with --oracle 2025 is
 *    refused because it was never observed (F-WR-072 covers Windows 11
 *    24H2 only);
 *  - --size takes a number of bytes with an optional K, M, G or T suffix
 *    (powers of 1024);
 *  - an option may be given once; a repeat is a usage error.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_mkfs.h"
#include "refs_name.h"
#include "refs_wver.h"

static const struct refs_mkfs_ver vers[] = {
	/* ReFS 1.x (spec 059 FR-001) */
	{ "1.1", REFS_WVER_11, "Windows Server 2012", "Server 2012" },
	{ "1.2", REFS_WVER_12, "Windows Server 2012 R2 and Windows 8.1",
	  "Server 2012 R2" },
	/* older Windows (spec 047 FR-001, F-V31-003, F-V32-008) */
	{ "3.1", 1, "Windows Server 2016 and newer (upgraded on mount)",
	  "Server 2016" },
	{ "3.2", 2, "Windows 10 1703 and newer (upgraded on mount)",
	  "Windows 10 1703" },
	{ "3.3", 3, "Windows 10 1709 and newer (upgraded on mount)",
	  "Windows 10 1709" },
	{ "3.4", 4, "Windows Server 2019 and newer (a newer Windows may upgrade it on mount)",
	  "Server 2019" },
	{ "3.7", 7, "Windows Server 2022 and newer", "Server 2022" },
	{ "3.14", 14, "Windows Server 2025 or Windows 11 24H2", "Server 2025" },
};

/**
 * refs_mkfs_ver_table() - the versions mkfs makes
 * @n: receives their number
 *
 * Return: the table.
 */
const struct refs_mkfs_ver *refs_mkfs_ver_table(size_t *n)
{
	if (n)
		*n = ARRAY_SIZE(vers);
	return vers;
}

/**
 * refs_mkfs_ver_find() - a version by the spelling of -V
 * @name: "1.1", "1.2", "3.1", "3.2", "3.3", "3.4", "3.7" or "3.14", nothing else
 *
 * Return: the entry or NULL.
 */
const struct refs_mkfs_ver *refs_mkfs_ver_find(const char *name)
{
	size_t i;

	if (!name)
		return NULL;
	for (i = 0; i < ARRAY_SIZE(vers); i++)
		if (!strcmp(name, vers[i].name))
			return &vers[i];
	return NULL;
}

/**
 * refs_mkfs_ver_by_minor() - a version by its minor number
 * @minor: 1, 2, 3, 4, 7 or 14, REFS_WVER_11 or REFS_WVER_12
 *
 * Return: the entry or NULL.
 */
const struct refs_mkfs_ver *refs_mkfs_ver_by_minor(u32 minor)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(vers); i++)
		if (vers[i].minor == minor)
			return &vers[i];
	return NULL;
}

/**
 * refs_mkfs_ver_help() - the version list with what each Windows needs
 * @out: buffer
 * @len: its size
 */
void refs_mkfs_ver_help(char *out, size_t len)
{
	size_t i, used = 0;

	if (!len)
		return;
	out[0] = 0;
	for (i = 0; i < ARRAY_SIZE(vers) && used < len; i++)
		used += snprintf(out + used, len - used, "  %-5s %s\n",
				 vers[i].name, vers[i].windows);
}

/**
 * refs_mkfs_note() - what the user should know about a version (FR-010)
 * @minor: the version
 *
 * Return: one line without a newline, or NULL.
 */
const char *refs_mkfs_note(u32 minor)
{
	if (minor == REFS_WVER_11)
		return "ReFS 1.1 is for Windows Server 2012; use 3.4 or later for newer Windows";
	if (minor == REFS_WVER_12)
		return "ReFS 1.2 is for Windows Server 2012 R2 and Windows 8.1; "
		       "use 3.4 or later for newer Windows";
	return NULL;
}

const char *refs_mkfs_usage(void)
{
	return "mkfs.refs -V 1.1|1.2|3.1|3.2|3.3|3.4|3.7|3.14 [-L LABEL] [-c 4096|65536] [-I]\n"
	       "          [--dev-drive] [--oracle 2025|win11] [-f] [-n] [-q] [--size BYTES]\n"
	       "          [--sector-size 512|4096] [--no-check] TARGET";
}

const char *refs_mkfs_help(void)
{
	return "Make an empty ReFS volume on TARGET (a block device or an image file)\n"
	       "as the Windows of the chosen version formats it.\n\n"
	       "  -V, --fs-version VERSION\n                   1.1, 1.2, 3.1, 3.2, 3.3, 3.4, 3.7 or 3.14 (required, no default; mkfs -t refs\n                   swallows -V, so use --fs-version there)\n"
	       "  -L LABEL         volume label, at most 32 UTF-16 code units\n"
	       "  -c BYTES         cluster size, 4096 (default) or 65536; 1.1 and 1.2: 65536 only\n"
	       "  -I               integrity streams on the root directory\n"
	       "  --dev-drive      make a Dev Drive (3.14 only)\n"
	       "  --oracle WHICH   3.14 checkpoint flags: 2025 (default) or win11\n"
	       "  -f               overwrite a recognised file system or partition table\n"
	       "  -n               dry run: print the layout, write nothing\n"
	       "  -q               quiet\n"
	       "  --size BYTES     create or extend an image file to this size\n"
	       "  --sector-size N  sector size of an image file: 512 (default) or 4096\n"
	       "  --no-check       skip the check of the result\n"
	       "  --help           this text\n\n"
	       "Exit status: 0 done, 1 refused by a check, 2 usage, 3 I/O error.\n";
}

static int fail(char *err, size_t errlen, const char *fmt, const char *arg)
{
	if (err && errlen)
		snprintf(err, errlen, fmt, arg ? arg : "");
	return REFS_MKFS_EXIT_USAGE;
}

/*
 * A decimal number (base 10 only: no 0x hex, no octal for a leading 0),
 * starting with a digit (no sign, no leading white space), with nothing
 * after it but a suffix where allowed
 */
static bool parse_u64(const char *s, u64 *out, bool suffix)
{
	char *end;
	unsigned long long v;
	u64 mul = 1;

	if (!s || *s < '0' || *s > '9')
		return false;
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno || end == s)
		return false;
	if (suffix && *end) {
		switch (*end) {
		case 'K':
			mul = 1ULL << 10;
			break;
		case 'M':
			mul = 1ULL << 20;
			break;
		case 'G':
			mul = 1ULL << 30;
			break;
		case 'T':
			mul = 1ULL << 40;
			break;
		default:
			return false;
		}
		end++;
	}
	if (*end || (mul > 1 && v > U64_MAX / mul))
		return false;
	*out = v * mul;
	return true;
}

/* Which option an argument is, and whether it takes a value */
enum opt {
	O_NONE, O_V, O_L, O_C, O_I, O_DEV, O_ORACLE, O_F, O_N, O_Q, O_SIZE,
	O_SECTOR, O_NOCHECK, O_HELP, O_SEED, O_TIME, O_MINCONT, O_VERSION
};

struct optdef {
	const char *name;
	char sh;
	enum opt id;
	bool val;
};

static const struct optdef defs[] = {
	{ "dev-drive", 0, O_DEV, false },
	{ "oracle", 0, O_ORACLE, true },
	{ "size", 0, O_SIZE, true },
	{ "sector-size", 0, O_SECTOR, true },
	{ "no-check", 0, O_NOCHECK, false },
	{ "help", 'h', O_HELP, false },
	{ "version", 0, O_VERSION, false },
	{ "seed", 0, O_SEED, true },
	{ "time", 0, O_TIME, true },
	{ "min-containers", 0, O_MINCONT, true },
	{ "fs-version", 'V', O_V, true },
	{ NULL, 'L', O_L, true },
	{ NULL, 'c', O_C, true },
	{ NULL, 'I', O_I, false },
	{ NULL, 'f', O_F, false },
	{ NULL, 'n', O_N, false },
	{ NULL, 'q', O_Q, false },
};

static int apply(struct refs_mkfs_opts *o, unsigned int *seen, enum opt id,
		 const char *val, char *err, size_t errlen)
{
	u64 v;
	size_t units;
	int ret;

	if (id != O_HELP && (*seen & (1U << id)))
		return fail(err, errlen, "an option was given twice (%s)",
			    val ? val : "");
	*seen |= 1U << id;
	switch (id) {
	case O_V: {
		const struct refs_mkfs_ver *ver = refs_mkfs_ver_find(val);
		char list[512];

		if (!ver) {
			refs_mkfs_ver_help(list, sizeof(list));
			if (err && errlen)
				snprintf(err, errlen,
					 "unknown version '%s'; the versions are:\n%s",
					 val, list);
			return REFS_MKFS_EXIT_USAGE;
		}
		o->minor = ver->minor;
		return 0;
	}
	case O_L:
		ret = refs_utf8_to_utf16(val, strlen(val), o->label,
					 REFS_MKFS_LABEL_MAX, &units);
		if (ret == -ENAMETOOLONG)
			return fail(err, errlen,
				    "the label is longer than 32 UTF-16 code units%s",
				    "");
		if (ret)
			return fail(err, errlen,
				    "the label is not valid UTF-8%s", "");
		o->label_len = units;
		return 0;
	case O_C:
		if (!parse_u64(val, &v, false) || (v != 4096 && v != 65536))
			return fail(err, errlen,
				    "the cluster size must be 4096 or 65536, not '%s'",
				    val);
		o->cluster_size = v;
		return 0;
	case O_I:
		o->integrity = true;
		return 0;
	case O_DEV:
		o->dev_drive = true;
		return 0;
	case O_ORACLE:
		if (!strcmp(val, "2025"))
			o->oracle = REFS_MKFS_ORACLE_2025;
		else if (!strcmp(val, "win11"))
			o->oracle = REFS_MKFS_ORACLE_WIN11;
		else
			return fail(err, errlen,
				    "--oracle takes 2025 or win11, not '%s'", val);
		o->oracle_set = true;
		return 0;
	case O_F:
		o->force = true;
		return 0;
	case O_N:
		o->dry_run = true;
		return 0;
	case O_Q:
		o->quiet = true;
		return 0;
	case O_SIZE:
		if (!parse_u64(val, &v, true) || !v)
			return fail(err, errlen, "bad --size '%s'", val);
		o->have_size = true;
		o->size = v;
		return 0;
	case O_SECTOR:
		if (!parse_u64(val, &v, false) || (v != 512 && v != 4096))
			return fail(err, errlen,
				    "the sector size must be 512 or 4096, not '%s'",
				    val);
		o->sector_size = v;
		return 0;
	case O_NOCHECK:
		o->no_check = true;
		return 0;
	case O_HELP:
		o->help = true;
		return 0;
	case O_VERSION:
		o->version = true;
		return 0;
	case O_SEED:
	case O_TIME:
	case O_MINCONT:
		/* test options: only the test build (refs_mkfs_testvals) has them */
		if (!refs_mkfs_testvals)
			return fail(err, errlen, "unknown option '--%s'",
				    id == O_SEED ? "seed" :
				    id == O_TIME ? "time" : "min-containers");
		break;
	default:
		break;
	}
	switch (id) {
	case O_SEED:
		if (!parse_u64(val, &v, false))
			return fail(err, errlen, "bad --seed '%s'", val);
		o->have_seed = true;
		o->seed = v;
		return 0;
	case O_TIME:
		if (!parse_u64(val, &v, false))
			return fail(err, errlen, "bad --time '%s'", val);
		o->have_time = true;
		o->filetime = v;
		return 0;
	case O_MINCONT:
		if (!parse_u64(val, &v, false) || !v || v > 0xFFFF)
			return fail(err, errlen, "bad --min-containers '%s'",
				    val);
		o->min_containers = v;
		return 0;
	default:
		return fail(err, errlen, "internal option error%s", "");
	}
}

static const struct optdef *find_long(const char *name, size_t len)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(defs); i++)
		if (defs[i].name && strlen(defs[i].name) == len &&
		    !strncmp(defs[i].name, name, len))
			return &defs[i];
	return NULL;
}

static const struct optdef *find_short(char c)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(defs); i++)
		if (defs[i].sh == c)
			return &defs[i];
	return NULL;
}

static int check_combination(struct refs_mkfs_opts *o, char *err, size_t errlen)
{
	if (!o->minor) {
		char list[512];

		refs_mkfs_ver_help(list, sizeof(list));
		if (err && errlen)
			snprintf(err, errlen,
				 "-V is required, there is no default version; the versions are:\n%s",
				 list);
		return REFS_MKFS_EXIT_USAGE;
	}
	if (!o->target)
		return fail(err, errlen, "no TARGET given%s", "");
	if (refs_wver_rf1x(o->minor) && o->cluster_size == 4096)
		return fail(err, errlen,
			    "ReFS 1.1 and 1.2 have 64 KiB clusters only: leave -c out, or use -c 65536%s",
			    "");
	if (!o->cluster_size)
		o->cluster_size = refs_wver_rf1x(o->minor) ? 65536 : 4096;
	if (o->dev_drive && o->minor != 14)
		return fail(err, errlen,
			    "--dev-drive needs -V 3.14: a Dev Drive is a 3.14 mode of Windows 11 24H2%s",
			    "");
	if (o->oracle_set && o->minor != 14)
		return fail(err, errlen, "--oracle applies to -V 3.14 only%s",
			    "");
	if (o->dev_drive) {
		if (o->oracle_set && o->oracle == REFS_MKFS_ORACLE_2025)
			return fail(err, errlen,
				    "--dev-drive with --oracle 2025 was never observed; use win11%s",
				    "");
		o->oracle = REFS_MKFS_ORACLE_WIN11;
	}
	return 0;
}

/**
 * refs_mkfs_opts_parse() - parse the command line
 * @argc: argument count, with argv[0] the program name
 * @argv: arguments; the target string is kept by pointer
 * @o: receives the options, zeroed first
 * @err: receives the reason for a usage error, one or more lines
 * @errlen: its size
 *
 * No version is a default: without -V the error lists the versions and
 * the Windows each needs (owner decision of 2026-12-02). With --help
 * nothing else is checked.
 *
 * Return: 0, or REFS_MKFS_EXIT_USAGE.
 */
int refs_mkfs_opts_parse(int argc, char *const *argv, struct refs_mkfs_opts *o,
			 char *err, size_t errlen)
{
	unsigned int seen = 0;
	bool only_args = false;
	int i, ret;

	memset(o, 0, sizeof(*o));
	if (err && errlen)
		err[0] = 0;
	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		const struct optdef *d;
		const char *val = NULL;

		if (only_args || a[0] != '-' || !a[1]) {
			if (o->target)
				return fail(err, errlen,
					    "more than one TARGET ('%s')", a);
			o->target = a;
			continue;
		}
		if (!strcmp(a, "--")) {
			only_args = true;
			continue;
		}
		if (a[1] == '-') {
			const char *eq = strchr(a + 2, '=');
			size_t nl = eq ? (size_t)(eq - a - 2) : strlen(a + 2);

			d = find_long(a + 2, nl);
			if (!d)
				return fail(err, errlen, "unknown option '%s'", a);
			if (d->val) {
				if (eq)
					val = eq + 1;
				else if (i + 1 < argc)
					val = argv[++i];
				else
					return fail(err, errlen,
						    "option '%s' needs a value", a);
			} else if (eq) {
				return fail(err, errlen,
					    "option '%s' takes no value", a);
			}
			ret = apply(o, &seen, d->id, val, err, errlen);
			if (ret)
				return ret;
			continue;
		}
		/* short options, several may follow one dash: -fn */
		for (a++; *a; a++) {
			d = find_short(*a);
			if (!d) {
				char opt[3] = { '-', *a, 0 };

				return fail(err, errlen, "unknown option '%s'", opt);
			}
			if (d->val) {
				if (a[1]) {
					val = a + 1;
				} else if (i + 1 < argc) {
					val = argv[++i];
				} else {
					char opt[3] = { '-', *a, 0 };

					return fail(err, errlen,
						    "option '%s' needs a value", opt);
				}
				ret = apply(o, &seen, d->id, val, err, errlen);
				if (ret)
					return ret;
				break;
			}
			ret = apply(o, &seen, d->id, NULL, err, errlen);
			if (ret)
				return ret;
		}
	}
	if (o->help || o->version)
		return 0;
	return check_combination(o, err, errlen);
}
