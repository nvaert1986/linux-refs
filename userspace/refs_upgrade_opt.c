// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_opt.c - the command line of refs-upgrade (spec 043 block A,
 * FR-001 to FR-003): a pure parser (no getopt state, so the fuzzer can run
 * it any number of times), the usage and the help text.
 *
 * Choices, not spec text:
 *  - --to takes exactly "3.4", "3.7" or "3.14"; any other value is a usage
 *    error that lists the steps, as mkfs.refs lists its versions (FR-001,
 *    FR-006); "3.2" and "3.3" say why they are no targets (spec 048
 *    FR-002);
 *  - the hidden options (--seed, --time, --stop-after) are accepted by every
 *    build and listed nowhere: --stop-after makes the half-done states for
 *    the Windows runs (plan block I.6), whose images must not carry the test
 *    build's marker; no step draws a random value or writes a time yet;
 *  - an option given twice is a usage error.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_upgrade.h"

/**
 * refs_upg_usage() - the usage line
 *
 * Return: the text, without "usage: ".
 */
const char *refs_upg_usage(void)
{
	return "refs-upgrade [-n|--check] [-y] [-q] [--no-check] [--partition N]\n"
	       "                    --to 3.4|3.7|3.14 TARGET";
}

/**
 * refs_upg_help() - the option lines of --help (the man page lists the same)
 *
 * Return: the text.
 */
const char *refs_upg_help(void)
{
	return "Upgrade an unmounted ReFS volume to a newer version, as the Windows\n"
	       "of that version upgrades it at mount. TARGET is a block device, a\n"
	       "partition or an image file.\n\n"
	       "  --to VERSION     3.4, 3.7 or 3.14 (required, no default)\n"
	       "  -n, --check      run every check and print the changes; write nothing\n"
	       "  -y, --yes        do not ask before writing\n"
	       "  -q, --quiet      print errors only\n"
	       "  --no-check       skip the strict check of the result\n"
	       "  --partition N    the ReFS volume in partition N of a disk image\n"
	       "  -h, --help       this text\n"
	       "  --version        the version of linux-refs\n\n"
	       "Exit status: 0 done (with --check: would run), 1 refused, 2 usage,\n"
	       "3 I/O error or the result failed the check.\n";
}

static int fail(char *err, size_t errlen, const char *fmt, const char *arg)
{
	if (err && errlen)
		snprintf(err, errlen, fmt, arg ? arg : "");
	return REFS_UPG_EXIT_USAGE;
}

/* A decimal number: digits only, nothing after them */
static bool parse_u64(const char *s, u64 *out)
{
	unsigned long long v;
	char *end;

	if (!s || *s < '0' || *s > '9')
		return false;
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno || *end)
		return false;
	*out = v;
	return true;
}

enum opt {
	O_TO, O_CHECK, O_YES, O_QUIET, O_NOCHECK, O_PART, O_HELP, O_VERSION,
	O_SEED, O_TIME, O_STOP
};

struct optdef {
	const char *name;
	char sh;
	enum opt id;
	bool val;
};

static const struct optdef defs[] = {
	{ "to", 0, O_TO, true },
	{ "check", 'n', O_CHECK, false },
	{ "yes", 'y', O_YES, false },
	{ "quiet", 'q', O_QUIET, false },
	{ "no-check", 0, O_NOCHECK, false },
	{ "partition", 0, O_PART, true },
	{ "help", 'h', O_HELP, false },
	{ "version", 0, O_VERSION, false },
	{ "seed", 0, O_SEED, true },
	{ "time", 0, O_TIME, true },
	{ "stop-after", 0, O_STOP, true },
};

/* --to: "3.4", "3.7" or "3.14" exactly (FR-001, FR-006; spec 048 FR-002) */
static int parse_to(struct refs_upg_opts *o, const char *val, char *err,
		    size_t errlen)
{
	char list[640], msg[160];

	o->to_arg = val;
	if (!strcmp(val, "3.2") || !strcmp(val, "3.3")) {
		if (err && errlen)
			snprintf(err, errlen,
				 "3.2 and 3.3 are not targets: Windows 10 1703 and 1709 volumes are upgraded to 3.4 or later, or left alone (F-WR-086)");
		return REFS_UPG_EXIT_USAGE;
	}
	if (!strcmp(val, "3.4"))
		o->to = 4;
	else if (!strcmp(val, "3.7"))
		o->to = 7;
	else if (!strcmp(val, "3.14"))
		o->to = 14;
	if (o->to)
		return 0;
	refs_upg_steps_text(list, sizeof(list));
	snprintf(msg, sizeof(msg), "%.60s", val);
	if (err && errlen)
		snprintf(err, errlen,
			 "no step to '%s': --to takes 3.4, 3.7 or 3.14; the steps are: %s",
			 msg, list);
	return REFS_UPG_EXIT_USAGE;
}

static int apply(struct refs_upg_opts *o, unsigned int *seen, enum opt id,
		 const char *val, char *err, size_t errlen)
{
	u64 v;

	if (id != O_HELP && (*seen & (1U << id)))
		return fail(err, errlen, "an option was given twice (%s)",
			    val ? val : "");
	*seen |= 1U << id;
	switch (id) {
	case O_TO:
		return parse_to(o, val, err, errlen);
	case O_CHECK:
		o->check = true;
		return 0;
	case O_YES:
		o->yes = true;
		return 0;
	case O_QUIET:
		o->quiet = true;
		return 0;
	case O_NOCHECK:
		o->no_check = true;
		return 0;
	case O_PART:
		if (!parse_u64(val, &v) || !v || v > 0xFFFF)
			return fail(err, errlen, "bad --partition '%s'", val);
		o->partition = v;
		return 0;
	case O_HELP:
		o->help = true;
		return 0;
	case O_VERSION:
		o->version = true;
		return 0;
	case O_SEED:
		if (!parse_u64(val, &v))
			return fail(err, errlen, "bad --seed '%s'", val);
		o->have_seed = true;
		o->seed = v;
		return 0;
	case O_TIME:
		if (!parse_u64(val, &v))
			return fail(err, errlen, "bad --time '%s'", val);
		o->have_time = true;
		o->filetime = v;
		return 0;
	case O_STOP:
		if (!parse_u64(val, &v) ||
		    (v != REFS_UPG_LINE_PAGES && v != REFS_UPG_LINE_VBR &&
		     v != REFS_UPG_LINE_CKPT_A && v != REFS_UPG_LINE_CKPT_B))
			return fail(err, errlen,
				    "--stop-after takes 1, 3, 4 or 5, not '%s'", val);
		o->stop_after = v;
		return 0;
	}
	return fail(err, errlen, "internal option error%s", "");
}

static const struct optdef *find_long(const char *name, size_t len)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(defs); i++)
		if (strlen(defs[i].name) == len && !strncmp(defs[i].name, name, len))
			return &defs[i];
	return NULL;
}

static const struct optdef *find_short(char c)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(defs); i++)
		if (defs[i].sh && defs[i].sh == c)
			return &defs[i];
	return NULL;
}

static int check_combination(const struct refs_upg_opts *o, char *err,
			     size_t errlen)
{
	char list[640];

	if (!o->to) {
		refs_upg_steps_text(list, sizeof(list));
		if (err && errlen)
			snprintf(err, errlen,
				 "--to is required, there is no default; the steps are: %s",
				 list);
		return REFS_UPG_EXIT_USAGE;
	}
	if (!o->target)
		return fail(err, errlen, "no TARGET given%s", "");
	if (o->check && o->stop_after)
		return fail(err, errlen, "--stop-after writes; not with --check%s",
			    "");
	return 0;
}

/**
 * refs_upg_opts_parse() - parse the command line
 * @argc: argument count, with argv[0] the program name
 * @argv: arguments; the target and the --to value are kept by pointer
 * @o: receives the options, zeroed first
 * @err: receives the reason for a usage error
 * @errlen: its size
 *
 * There is no default target version: without --to, and with a value other
 * than 3.7 or 3.14, the error lists the steps and the Windows each imitates
 * (FR-001). With --help or --version nothing else is checked.
 *
 * Return: 0, or REFS_UPG_EXIT_USAGE.
 */
int refs_upg_opts_parse(int argc, char *const *argv, struct refs_upg_opts *o,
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

		if (!a)
			break;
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
				else if (i + 1 < argc && argv[i + 1])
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
		/* short options, several may follow one dash: -ny */
		for (a++; *a; a++) {
			char opt[3] = { '-', *a, 0 };

			d = find_short(*a);
			if (!d)
				return fail(err, errlen, "unknown option '%s'", opt);
			ret = apply(o, &seen, d->id, NULL, err, errlen);
			if (ret)
				return ret;
		}
	}
	if (o->help || o->version)
		return 0;
	return check_combination(o, err, errlen);
}
