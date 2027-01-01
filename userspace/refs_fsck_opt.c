// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_opt.c - the command line of fsck.refs (spec 058 FR-001 to
 * FR-004, FR-041): a pure parser without getopt state, so a fuzzer can run
 * it any number of times, the usage and the help text.
 *
 * Choices, not spec text:
 *  - short options may be joined (-nq), as fsck(8) passes them;
 *  - fsck(8) and its callers pass -a or -p at boot; with any of the repair
 *    options they are a usage error, never a silent repair;
 *  - an option given twice is accepted when it takes no value.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_fsck.h"
#include "refs_util.h"

/**
 * refs_fsck_usage() - the usage lines
 *
 * Return: the text, without "usage: ".
 */
const char *refs_fsck_usage(void)
{
	return "fsck.refs [-n] [-q] [--partition N] DEVICE\n"
	       "       fsck.refs --repair [-y] --undo-file FILE [--partition N] DEVICE\n"
	       "       fsck.refs --undo FILE [--partition N] DEVICE";
}

/**
 * refs_fsck_help() - the option lines of --help (the man page lists the same)
 *
 * Return: the text.
 */
const char *refs_fsck_help(void)
{
	return "Check a ReFS volume that is not mounted and repair it on request.\n"
	       "DEVICE is a block device, a partition or an image file.\n\n"
	       "  -n                 check and report, write nothing (the default)\n"
	       "  --repair           repair what can be repaired without losing a file;\n"
	       "                     asks once per kind of damage\n"
	       "  -y                 as --repair, without asking\n"
	       "  --undo-file FILE   keep the old content of every changed block in FILE\n"
	       "                     (a new file, not on the volume itself)\n"
	       "  --no-undo          repair without an undo file\n"
	       "  --undo FILE        take a repair back with its undo file\n"
	       "  -a, -p             at boot: a short look, no repair\n"
	       "  -q, --quiet        print the result only\n"
	       "  --partition N      the ReFS volume in partition N of a disk image\n"
	       "  -h, --help         this text\n"
	       "  -V, --version      the version of linux-refs\n\n"
	       "Exit status: 0 nothing wrong, 1 errors repaired, 4 errors left,\n"
	       "8 operational error, 16 usage error, 32 cancelled.\n";
}

static int fail(char *err, size_t errlen, const char *fmt, const char *arg)
{
	if (err && errlen)
		snprintf(err, errlen, fmt, arg);
	return REFS_FSCK_EXIT_USAGE;
}

/* What was asked for, before it is one mode */
struct want {
	bool report;
	bool repair;
	bool boot;
	bool undo;
	bool file;
};

static bool short_opt(struct refs_fsck_opts *o, struct want *w, char c)
{
	switch (c) {
	case 'n':
		w->report = true;
		return true;
	case 'y':
		w->repair = true;
		o->yes = true;
		return true;
	case 'a':
	case 'p':
		w->boot = true;
		return true;
	case 'q':
		o->quiet = true;
		return true;
	case 'h':
		o->help = true;
		return true;
	case 'V':
		o->version = true;
		return true;
	}
	return false;
}

static bool long_flag(struct refs_fsck_opts *o, struct want *w, const char *s)
{
	if (!strcmp(s, "--repair"))
		w->repair = true;
	else if (!strcmp(s, "--no-undo"))
		o->no_undo = true;
	else if (!strcmp(s, "--quiet"))
		o->quiet = true;
	else if (!strcmp(s, "--help"))
		o->help = true;
	else if (!strcmp(s, "--version"))
		o->version = true;
	else
		return false;
	return true;
}

/* The value of "--name VALUE" or "--name=VALUE", NULL when @s is another */
static const char *value_of(const char *s, const char *name, const char *next,
			    int *used, bool *match)
{
	size_t n = strlen(name);

	*match = !strncmp(s, name, n) && (!s[n] || s[n] == '=');
	if (!*match)
		return NULL;
	if (s[n] == '=')
		return s[n + 1] ? s + n + 1 : NULL;
	if (next)
		*used = 2;
	return next && *next ? next : NULL;
}

static int parse_partition(const char *s, u32 *out)
{
	unsigned long v;
	char *end;

	if (*s < '0' || *s > '9')
		return -EINVAL;
	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno || *end || !v || v > 0xFFFF)
		return -EINVAL;
	*out = v;
	return 0;
}

static int long_value(struct refs_fsck_opts *o, struct want *w, const char *s,
		      const char *next, int *used, char *err, size_t errlen)
{
	const char *v;
	bool match;

	v = value_of(s, "--undo-file", next, used, &match);
	if (match) {
		if (!v || o->undo_file)
			return fail(err, errlen, "%s takes one file name",
				    "--undo-file");
		o->undo_file = v;
		w->file = true;
		return 0;
	}
	v = value_of(s, "--undo", next, used, &match);
	if (match) {
		if (!v || o->undo_file)
			return fail(err, errlen, "%s takes one file name",
				    "--undo");
		o->undo_file = v;
		w->undo = true;
		return 0;
	}
	v = value_of(s, "--partition", next, used, &match);
	if (match) {
		if (!v || o->partition || parse_partition(v, &o->partition))
			return fail(err, errlen, "bad --partition '%s'",
				    v ? v : "");
		return 0;
	}
	return fail(err, errlen, "unknown option '%s'", s);
}

static int combine(struct refs_fsck_opts *o, const struct want *w, char *err,
		   size_t errlen)
{
	int modes = w->report + w->repair + w->boot + w->undo;

	if (!o->target)
		return fail(err, errlen, "no DEVICE given%s", "");
	if (modes > 1)
		return fail(err, errlen,
			    "-n, --repair (or -y), -a (or -p) and --undo exclude each other%s",
			    "");
	if (!w->repair && (w->file || o->no_undo))
		return fail(err, errlen, "%s goes with --repair",
			    w->file ? "--undo-file" : "--no-undo");
	if (w->file && o->no_undo)
		return fail(err, errlen,
			    "--undo-file and --no-undo exclude each other%s", "");
	if (w->repair && !w->file && !o->no_undo)
		return fail(err, errlen,
			    "a repair needs --undo-file FILE, so that it can be taken back (or --no-undo to do without)%s",
			    "");
	o->mode = w->repair ? REFS_FSCK_REPAIR : w->boot ? REFS_FSCK_BOOT :
		  w->undo ? REFS_FSCK_UNDO : REFS_FSCK_REPORT;
	return 0;
}

/**
 * refs_fsck_opts_parse() - parse the command line
 * @argc: argument count, with argv[0] the program name
 * @argv: arguments; the values are kept by pointer
 * @o: result
 * @err: message of a usage error
 * @errlen: its size
 *
 * Return: 0, or REFS_FSCK_EXIT_USAGE with @err set. With @o->help or
 * @o->version set nothing else is checked.
 */
int refs_fsck_opts_parse(int argc, char *const *argv,
			 struct refs_fsck_opts *o, char *err, size_t errlen)
{
	struct want w = {};
	bool end = false;
	int i, used, ret;

	memset(o, 0, sizeof(*o));
	if (err && errlen)
		*err = 0;
	for (i = 1; i < argc; i += used) {
		const char *s = argv[i], *c;

		used = 1;
		if (end || s[0] != '-' || !s[1]) {
			if (o->target)
				return fail(err, errlen,
					    "one DEVICE only, not also '%s'", s);
			if (!*s)
				return fail(err, errlen, "an empty DEVICE%s", "");
			o->target = s;
		} else if (!strcmp(s, "--")) {
			end = true;
		} else if (s[1] == '-') {
			if (long_flag(o, &w, s))
				continue;
			ret = long_value(o, &w, s, i + 1 < argc ? argv[i + 1] : NULL,
					 &used, err, errlen);
			if (ret)
				return ret;
		} else {
			for (c = s + 1; *c; c++)
				if (!short_opt(o, &w, *c))
					return fail(err, errlen,
						    "unknown option '%s'", s);
		}
	}
	if (o->help || o->version)
		return 0;
	return combine(o, &w, err, errlen);
}
