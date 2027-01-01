// SPDX-License-Identifier: GPL-2.0-only
/*
 * fsck.refs - check a ReFS volume that is not mounted (spec 058). This file
 * is the tool's main(): the command line, the in-use check, the open and
 * the messages.
 *
 * Usage: see refs_fsck_usage(). Exit status: those of fsck(8), see
 * refs_fsck.h.
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "refs_ckpt.h"
#include "refs_dev_inuse.h"
#include "refs_fsck.h"
#include "refs_replay.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_volume.h"

#ifndef REFS_VERSION
#define REFS_VERSION "unknown"
#endif

#define NAME	"fsck.refs"

/*
 * FR-005: the report of a volume in use may be wrong, so it says so and
 * goes on
 */
static void warn_in_use(const char *path, const struct stat *st)
{
	char why[256];
	int ret = refs_inuse_check(NULL, st, why, sizeof(why));

	if (ret > 0)
		fprintf(stderr, NAME
			": warning: %s is in use (%s): the result may be wrong\n",
			path, why);
	else if (ret < 0)
		fprintf(stderr, NAME
			": warning: cannot tell whether %s is in use: the result may be wrong\n",
			path);
}

/* FR-003: the short look at boot */
static int boot(const struct refs_volume *vol, const char *path)
{
	printf(NAME ": %s: ReFS %u.%u, %s\n", path,
	       vol->vbr.v1x ? 1 : vol->vbr.major, vol->vbr.minor,
	       vol->ck.unclean ? "not shut down cleanly" : "clean");
	return REFS_FSCK_EXIT_OK;
}

/* The volume is opened many times: each message of the core once in a row */
static void log_once(enum refs_log_level level, const char *line)
{
	static char last[512];

	if (!strncmp(last, line, sizeof(last) - 1))
		return;
	snprintf(last, sizeof(last), "%s", line);
	fprintf(stderr, NAME ": %s%s\n",
		level == REFS_LOG_ERR ? "error: " :
		level == REFS_LOG_WARN ? "warning: " : "", line);
}

/* The most a replay in memory may change */
#define REPLAY_LIMIT	0x40000000ULL

/*
 * What a mount would make of the volume, up to its clean end: only then is
 * the allocator as exact as the check wants it. NULL: not possible.
 */
static struct refs_dev *finished(struct refs_dev *dev)
{
	struct refs_fsck_replay f;
	struct refs_dev *ovl;

	if (refs_rovl_create(dev, false, REPLAY_LIMIT, &ovl))
		return NULL;
	if (!refs_fsck_fix_replay(ovl, &f))
		return ovl;
	refs_dev_put(ovl);
	return NULL;
}

/*
 * FR-050, FR-051: a volume that was not shut down cleanly, in memory: as a
 * read-write mount leaves it, or a read-only one where the writer refuses.
 * On success @dev and @vol are those of that state.
 */
static enum refs_fsck_state replay(struct refs_dev **dev,
				   struct refs_volume **vol)
{
	struct refs_replay r = {};
	struct refs_volume *after;
	int ret;

	if (!(*vol)->ck.unclean)
		return REFS_FSCK_AS_IS;
	r.dev = finished(*dev);
	if (!r.dev) {
		if ((*vol)->vbr.v1x)
			return REFS_FSCK_AS_IS;
		ret = refs_replay_prepare(*dev, NULL, REFS_REPLAY_MEMORY, 0,
					  &r);
		if (ret) {
			fprintf(stderr, NAME ": the log cannot be replayed: %s\n",
				r.msg[0] ? r.msg : refs_tool_errtext(ret));
			return REFS_FSCK_AS_IS;
		}
		/* already part of the last checkpoint */
		if (!r.dev)
			return REFS_FSCK_AS_IS;
	}
	ret = refs_volume_open(r.dev, NULL, &after);
	if (ret) {
		fprintf(stderr, NAME ": the replayed state cannot be opened: %s\n",
			refs_tool_errtext(ret));
		refs_dev_put(r.dev);
		return REFS_FSCK_AS_IS;
	}
	refs_volume_close(*vol);
	/* the overlay reads the volume's device: that one goes last */
	*vol = after;
	*dev = r.dev;
	return REFS_FSCK_REPLAYED;
}

static int report(struct refs_volume *vol, enum refs_fsck_state state,
		  const struct refs_fsck_opts *o)
{
	struct refs_strict_report r = {};
	int ret;

	if (!refs_strict_supported(vol)) {
		fprintf(stderr, NAME ": ReFS %u.%u cannot be checked: ",
			vol->vbr.major, vol->vbr.minor);
		fputs("this version is not known well enough\n", stderr);
		return REFS_FSCK_EXIT_ERROR;
	}
	ret = refs_fsck_look(vol, &r);
	if (ret) {
		fprintf(stderr, NAME ": the check could not run: %s\n",
			refs_tool_errtext(ret));
		ret = REFS_FSCK_EXIT_ERROR;
	} else {
		ret = refs_fsck_report(stdout, vol, &r, state, o->quiet);
	}
	refs_strict_free(&r);
	return ret;
}

/* FR-002: the question on the terminal */
static int ask(void *ctx, const char *question)
{
	char line[64];
	FILE *tty;
	int yes;

	(void)ctx;
	fflush(stdout);
	tty = fopen("/dev/tty", "r+");
	if (!tty)
		return -ECANCELED;
	fputs(question, tty);
	fflush(tty);
	if (!fgets(line, sizeof(line), tty))
		yes = -ECANCELED;
	else
		yes = !strcmp(line, "y\n") || !strcmp(line, "Y\n") ||
		      !strcmp(line, "yes\n");
	fclose(tty);
	return yes;
}

/* FR-041: the undo file is lost with the disk it lies on */
static void warn_same_disk(const char *file, const struct stat *target)
{
	const char *slash = strrchr(file, '/');
	char dir[PATH_MAX];
	struct stat st;

	snprintf(dir, sizeof(dir), "%.*s",
		 slash ? (int)(slash - file) + (slash == file) : 1,
		 slash ? file : ".");
	if (stat(dir, &st) < 0)
		return;
	if (S_ISBLK(target->st_mode) ?
	    refs_inuse_same_disk(st.st_dev, target->st_rdev) :
	    st.st_dev == target->st_dev)
		fprintf(stderr, NAME
			": warning: the undo file is on the same disk as the volume\n");
}

/* A repair or its undo: the volume is held exclusively */
static int change(const struct refs_fsck_opts *o, const struct stat *st)
{
	struct refs_tool t = { .name = NAME, .partition = o->partition,
			       .rw = true };
	struct refs_fsck_run run = {
		.undo_file = o->no_undo ? NULL : o->undo_file,
		.yes = o->yes, .quiet = o->quiet, .ask = ask, .out = stdout,
	};
	char why[256];
	int ret;

	ret = refs_inuse_check(NULL, st, why, sizeof(why));
	if (ret) {
		fprintf(stderr, NAME ": %s: %s; nothing was written\n", o->target,
			ret > 0 ? why : "cannot tell whether it is in use");
		return REFS_FSCK_EXIT_ERROR;
	}
	if (o->mode == REFS_FSCK_REPAIR && run.undo_file)
		warn_same_disk(run.undo_file, st);
	if (refs_tool_open(&t, o->target, &run.dev))
		return REFS_FSCK_EXIT_ERROR;
	ret = o->mode == REFS_FSCK_UNDO ? refs_fsck_unrepair(&run) :
					  refs_fsck_repair(&run);
	refs_dev_put(run.dev);
	return ret;
}

int main(int argc, char **argv)
{
	struct refs_tool t = { .name = NAME };
	struct refs_open_opts oo = {};
	enum refs_fsck_state state;
	struct refs_volume *vol;
	struct refs_fsck_opts o;
	struct refs_dev *dev, *top = NULL;
	struct stat st;
	char err[256];
	int ret;

	refs_user_set_log_fn(log_once);
	ret = refs_fsck_opts_parse(argc, argv, &o, err, sizeof(err));
	if (ret) {
		fprintf(stderr, NAME ": %s\nusage: %s\n", err,
			refs_fsck_usage());
		return ret;
	}
	if (o.version) {
		printf(NAME " (linux-refs) %s\n", REFS_VERSION);
		return 0;
	}
	if (o.help) {
		printf("usage: %s\n\n%s", refs_fsck_usage(), refs_fsck_help());
		return 0;
	}
	if (stat(o.target, &st) < 0) {
		fprintf(stderr, NAME ": %s: %s\n", o.target, strerror(errno));
		return REFS_FSCK_EXIT_ERROR;
	}
	if (!S_ISBLK(st.st_mode) && !S_ISREG(st.st_mode)) {
		fprintf(stderr, NAME ": %s is neither a block device nor an image file\n",
			o.target);
		return REFS_FSCK_EXIT_ERROR;
	}
	if (o.mode == REFS_FSCK_REPAIR || o.mode == REFS_FSCK_UNDO)
		return change(&o, &st);
	if (o.mode == REFS_FSCK_REPORT)
		warn_in_use(o.target, &st);
	t.partition = o.partition;
	if (refs_tool_open(&t, o.target, &dev))
		return o.mode == REFS_FSCK_BOOT ? REFS_FSCK_EXIT_LEFT :
						  REFS_FSCK_EXIT_ERROR;
	ret = refs_volume_open(dev, &oo, &vol);
	if (ret) {
		fprintf(stderr, NAME ": %s cannot be opened as ReFS: %s\n",
			o.target, refs_tool_errtext(ret));
		refs_dev_put(dev);
		return o.mode == REFS_FSCK_BOOT ? REFS_FSCK_EXIT_LEFT :
						  REFS_FSCK_EXIT_ERROR;
	}
	if (o.mode == REFS_FSCK_BOOT) {
		ret = boot(vol, o.target);
	} else {
		top = dev;
		state = replay(&top, &vol);
		ret = report(vol, state, &o);
	}
	refs_volume_close(vol);
	if (top && top != dev)
		refs_dev_put(top);
	refs_dev_put(dev);
	return ret;
}
