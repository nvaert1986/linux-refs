// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-upgrade - bring an unmounted ReFS volume to a newer version offline,
 * the way the Windows of the target version upgrades it at mount (spec
 * 043). This file is the tool's main(): the command line, the in-use
 * check, the open, the plan (classification, checks, change list), the
 * question on the terminal, the run and its messages.
 *
 * Usage: see refs_upg_usage(). Exit status: 0 done (with --check: would
 * run), 1 refused, 2 usage, 3 I/O error or the result failed the check.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fs.h>

#include "refs_alloc.h"
#include "refs_tool.h"
#include "refs_upgrade.h"
#include "refs_user.h"

#ifndef REFS_VERSION
#define REFS_VERSION "unknown"
#endif

#define NAME	"refs-upgrade"

/* Can the target be written at all (FR-009: the writer's detection) */
static bool target_rodev(const char *path, const struct stat *st)
{
	int ro = 0, fd;

	if (access(path, W_OK))
		return true;
	if (!S_ISBLK(st->st_mode))
		return false;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0)
		return true;
	if (ioctl(fd, BLKROGET, &ro) < 0)
		ro = 0;
	close(fd);
	return ro != 0;
}

/* FR-002: the question on the terminal; -1 when there is none */
static int ask(const struct refs_upg_class *c)
{
	char line[64];
	FILE *tty;
	int yes;

	tty = fopen("/dev/tty", "r+");
	if (!tty)
		return -1;
	fprintf(tty, "%s 3.%u to 3.%u? This cannot be undone. [y/N] ",
		c->state == REFS_UPG_SOURCE ? "Upgrade" : "Finish the upgrade",
		c->step->from, c->step->to);
	fflush(tty);
	yes = fgets(line, sizeof(line), tty) &&
	      (!strcmp(line, "y\n") || !strcmp(line, "Y\n") ||
	       !strcmp(line, "yes\n"));
	fclose(tty);
	return yes;
}

/*
 * Files and folders keep the record of the version before. On 3.7 and 3.14
 * Windows converts one when it opens the file; from a read-only disk it does
 * not read it (Server 2022: error 793, Server 2025: file not found), also
 * after its own upgrade. On 3.4 it converts nothing.
 */
static void report_done(const struct refs_upg_class *c, bool no_check)
{
	printf(NAME ": done: the volume is 3.%u%s\n", c->step->to,
	       no_check ? " (not checked: --no-check)" :
	       ", the strict check passed");
	if (c->step->to < 7)
		return;
	/* the name on every line: a script can tell them from the change list */
	fputs(NAME ": warning: Windows may not read some files while the disk is read-only\n"
	      NAME ": attach it writable in Windows once and open every file there\n"
	      NAME ": Windows' own upgrade does the same; no data is damaged\n", stdout);
}

int main(int argc, char **argv)
{
	struct refs_tool t = { .name = NAME };
	struct refs_upg_opts o;
	struct refs_upg_class c;
	struct refs_upg_run r = {};
	struct refs_dev *dev = NULL;
	char err[REFS_UPG_ERR_LEN * 4], why[256];
	char *text;
	struct stat st;
	bool rodev;
	int ret;

#ifdef REFS_UPG_TEST_VALUES
	refs_upg_testvals_enable();
	/* the counts beta3 to beta6 wrote, for tests/kernel/write-itest.sh */
	refs_alloc_test_upg_clock = !!getenv("REFS_TEST_UPG_CLOCK");
#endif
	ret = refs_upg_opts_parse(argc, argv, &o, err, sizeof(err));
	if (ret) {
		fprintf(stderr, NAME ": %s\nusage: %s\n", err, refs_upg_usage());
		return ret;
	}
	if (o.version) {
		printf(NAME " (linux-refs) %s\n", REFS_VERSION);
		return 0;
	}
	if (o.help) {
		printf("usage: %s\n\n%s", refs_upg_usage(), refs_upg_help());
		return 0;
	}
	/* FR-008: not mounted, not held (as mkfs.refs) */
	if (stat(o.target, &st) < 0) {
		fprintf(stderr, NAME ": %s: %s\n", o.target, strerror(errno));
		return errno == ENOENT ? REFS_UPG_EXIT_USAGE : REFS_UPG_EXIT_IO;
	}
	if (!S_ISBLK(st.st_mode) && !S_ISREG(st.st_mode)) {
		fprintf(stderr, NAME ": %s is neither a block device nor an image file\n",
			o.target);
		return REFS_UPG_EXIT_USAGE;
	}
	ret = refs_inuse_check(NULL, &st, why, sizeof(why));
	if (ret < 0) {
		fprintf(stderr, NAME
			": cannot tell whether %s is in use: the mount table cannot be read whole; nothing was written\n",
			o.target);
		return REFS_UPG_EXIT_REFUSED;
	}
	if (ret) {
		fprintf(stderr, NAME ": %s is in use: %s; nothing was written\n",
			o.target, why);
		return REFS_UPG_EXIT_REFUSED;
	}
	rodev = target_rodev(o.target, &st);
	t.partition = o.partition;
	t.rw = !o.check;
	ret = refs_tool_open(&t, o.target, &dev);
	if (ret) {
		if (ret == -EBUSY)
			fprintf(stderr, NAME ": %s is in use; nothing was written\n",
				o.target);
		else
			fprintf(stderr, NAME ": nothing was written\n");
		return ret == -EBUSY || ret == -ENOENT || ret == -EOPNOTSUPP ?
		       REFS_UPG_EXIT_REFUSED : REFS_UPG_EXIT_IO;
	}
	text = calloc(1, 16384);
	if (!text) {
		refs_dev_put(dev);
		return REFS_UPG_EXIT_IO;
	}
	ret = refs_upg_plan(dev, &o, rodev, &c, text, 16384, err, sizeof(err));
	if (ret) {
		fprintf(stderr, NAME ": %s\n", err);
		goto out;
	}
	if (!o.quiet)
		fputs(text, stdout);
	if (c.state == REFS_UPG_TARGET)
		goto out;
	if (o.check) {
		if (!o.quiet)
			printf(NAME ": check only: the %s would run; nothing was written\n",
			       c.state == REFS_UPG_SOURCE ? "upgrade" :
			       "rest of the upgrade");
		goto out;
	}
	if (!o.yes) {
		int a = ask(&c);

		if (a < 0) {
			fprintf(stderr, "%s",
				NAME ": no terminal to ask; pass -y; nothing was written\n");
			ret = REFS_UPG_EXIT_REFUSED;
			goto out;
		}
		if (!a) {
			fprintf(stderr, NAME ": not confirmed; nothing was written\n");
			ret = REFS_UPG_EXIT_REFUSED;
			goto out;
		}
	}
	r.dev = dev;
	r.opts = &o;
	ret = refs_upg_apply(&r, &c, err, sizeof(err));
	if (ret) {
		fprintf(stderr, NAME ": %s\n", err);
		goto out;
	}
	if (o.quiet)
		goto out;
	if (o.stop_after)
		printf(NAME
		       ": stopped after line %u on request: the volume is %s; run refs-upgrade again to finish it\n",
		       r.lines_done, refs_upg_state_name(r.state_after));
	else
		report_done(&c, o.no_check);
out:
	free(text);
	refs_dev_put(dev);
	return ret;
}
