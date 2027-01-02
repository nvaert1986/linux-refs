// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_run.c - a repair and its undo from start to end (spec 058
 * FR-002, FR-023, FR-040 to FR-042): the order of the steps, the questions,
 * the undo file, then the writes. The tool (tools/fsck-refs.c) opens the
 * device and asks on the terminal. Userspace only.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "refs_ckpt.h"
#include "refs_fsck.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_volume.h"

/* Changed blocks of one step, and all old content: in memory */
#define RUN_LIMIT	0x40000000ULL

#define BIT_OF(c)	(1U << REFS_CLS_##c)

static const struct refs_fsck_step boot_step = {
	"the boot sector", BIT_OF(VBR), 0, refs_fsck_fix_vbr, NULL
};

/*
 * FR-023: copies, tables, record fields and counters, the allocator last;
 * each step works on the findings the one before left
 */
static const struct refs_fsck_step steps[] = {
	{ "the copy of the boot sector", BIT_OF(VBR), 0,
	  refs_fsck_fix_vbr_copy, NULL },
	{ "the superblock copies", BIT_OF(SUPB), 0, refs_fsck_fix_supb, NULL },
	{ "the checkpoint", BIT_OF(CKPT), 0, refs_fsck_fix_ckpt, NULL },
	{ "the damaged tables",
	  BIT_OF(OBJTAB) | BIT_OF(SYSTWIN) | BIT_OF(UPCASE) | BIT_OF(INTEG) |
	  BIT_OF(PARENT), 0, refs_fsck_fix_tables, NULL },
	{ "the file sizes", BIT_OF(SIZE), REFS_FSCK_MAY_SIZE,
	  refs_fsck_fix_size, NULL },
	{ "the numbers of names", BIT_OF(LINKS), REFS_FSCK_MAY_LINKS,
	  refs_fsck_fix_links, NULL },
	{ "the counters of tables and containers",
	  BIT_OF(ROWS) | BIT_OF(CONT), 0, refs_fsck_fix_used, NULL },
	{ "clusters in use that are marked free", BIT_OF(INUSE), 0,
	  refs_fsck_fix_inuse, NULL },
	/* only for COUNT; the counters of containers have to go along then */
	{ "the counts of free space, and those of containers",
	  BIT_OF(COUNT) | BIT_OF(CONT), 0, refs_fsck_fix_count, NULL },
	{ "the lost space", BIT_OF(LEAK), 0, refs_fsck_fix_leak, NULL },
	{ "the limits in the tables of free space", BIT_OF(SEP), 0,
	  refs_fsck_fix_sep, NULL },
	{ "the marks of full parts of the volume", BIT_OF(NC), 0,
	  refs_fsck_fix_nc, NULL },
};

static void __printf(2, 3) say(const struct refs_fsck_run *run,
			       const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(run->out, fmt, ap);
	va_end(ap);
}

/* The kinds of damage in @r that @st repairs */
static u32 present(const struct refs_strict_report *r,
		   const struct refs_fsck_step *st)
{
	u32 i, set = 0;

	for (i = 0; i < r->n; i++)
		if (r->f[i].sev != REFS_STRICT_INFO)
			set |= 1U << r->f[i].at.cls;
	if (st->classes & BIT_OF(COUNT) && !(set & BIT_OF(COUNT)))
		return 0;
	return set & st->classes;
}

/* Every kind of @set has its proof on this version (FR-030) */
static bool may(const struct refs_volume *vol, u32 set)
{
	unsigned int c;

	for (c = 0; c < REFS_CLS_NR; c++)
		if (set & (1U << c) && !refs_fsck_can(vol, c))
			return false;
	return true;
}

/* Return: 1 yes, 0 no, -ECANCELED nobody answers */
static int answer(const struct refs_fsck_run *run, const char *what)
{
	char q[128];

	if (run->yes)
		return 1;
	snprintf(q, sizeof(q), "Repair %s? [y/N] ", what);
	return run->ask ? run->ask(run->ask_ctx, q) : -ECANCELED;
}

static int start(const struct refs_fsck_run *run, struct refs_fsck_eng **e)
{
	int ret = refs_fsck_eng_new(run->dev, RUN_LIMIT, NULL, e), yes;

	if (!ret || ret == -ENOMEM)
		return ret;
	/* perhaps only the boot sector: its copy may still be good (R14) */
	if (refs_fsck_eng_new(run->dev, RUN_LIMIT, &boot_step, e))
		return ret;
	say(run, "The boot sector is bad, its copy is good.\n");
	yes = answer(run, boot_step.name);
	if (yes > 0)
		return 0;
	refs_fsck_eng_free(*e);
	*e = NULL;
	return yes ? yes : ret;
}

/*
 * FR-050, FR-051: a question of its own, before the others. A no, or a
 * refusal of the log, leaves the volume for reporting only.
 */
static int unclean(const struct refs_fsck_run *run, struct refs_fsck_eng *e)
{
	struct refs_fsck_replay f = {};
	const struct refs_fsck_step st = {
		"the replay", 0, 0, refs_fsck_fix_replay, &f
	};
	struct refs_volume *vol;
	bool v1x, open, done;
	int ret;

	ret = refs_volume_open(refs_fsck_eng_dev(e), NULL, &vol);
	if (ret)
		return ret;
	v1x = vol->vbr.v1x;
	open = vol->ck.unclean;
	refs_volume_close(vol);
	if (!open)
		return 0;
	say(run, "This volume was not shut down cleanly.\n");
	ret = run->yes ? 1 : !run->ask ? -ECANCELED :
	      run->ask(run->ask_ctx, v1x ?
		       "Take its last complete state, as a mount does? [y/N] " :
		       "Replay its log, as a mount does? [y/N] ");
	if (ret <= 0)
		return ret;
	ret = refs_fsck_eng_base(e, &st, &done);
	if (ret == -ENOMEM)
		return ret;
	if (!done)
		say(run, "That is not possible: %s.\n",
		    f.msg[0] ? f.msg : ret ? refs_tool_errtext(ret) :
		    "the result cannot be written to");
	else if (v1x)
		say(run, "Done in memory.\n");
	else
		say(run, "Replayed in memory: %u changes.\n", f.applied);
	if (done && f.dropped) {
		say(run, "An entry of the log is damaged: ");
		say(run, "%u later ones are ignored, as Windows does.\n", f.dropped);
	}
	return 0;
}

/* What the user said to a step, and why it failed when it did */
struct outcome {
	int yes;		/* 1, 0, or -1: not asked yet */
	bool refused;
	char why[256];
};

/* One round over the steps; @made: one of them repaired something */
static int round_of(const struct refs_fsck_run *run, struct refs_fsck_eng *e,
		    struct outcome *out, bool *made)
{
	struct refs_volume *vol;
	unsigned int i;
	int ret;

	*made = false;
	for (i = 0; i < ARRAY_SIZE(steps); i++) {
		const struct refs_fsck_step *st = &steps[i];
		u32 set = present(refs_fsck_eng_report(e), st);
		enum refs_fsck_try res;
		bool can;

		if (!set || !out[i].yes)
			continue;
		ret = refs_volume_open(refs_fsck_eng_dev(e), NULL, &vol);
		if (ret)
			return ret;
		can = may(vol, set);
		refs_volume_close(vol);
		if (!can)
			continue;	/* the report says so */
		if (out[i].yes < 0) {
			ret = answer(run, st->name);
			if (ret < 0)
				return ret;
			out[i].yes = ret;
			if (!ret)
				continue;
		}
		ret = refs_fsck_eng_try(e, st, &res, out[i].why,
					sizeof(out[i].why));
		if (ret)
			return ret;
		out[i].refused = res == REFS_FSCK_REFUSED;
		*made |= res == REFS_FSCK_DONE;
	}
	return 0;
}

/*
 * Make the steps the user wants, in memory. One kind of damage can keep
 * another from being repaired, or even hide it: as long as a step repairs
 * something, the others get another try.
 */
static int try_steps(const struct refs_fsck_run *run, struct refs_fsck_eng *e)
{
	struct outcome out[ARRAY_SIZE(steps)];
	unsigned int i, n;
	bool made = true;
	int ret;

	memset(out, 0, sizeof(out));
	for (i = 0; i < ARRAY_SIZE(steps); i++)
		out[i].yes = -1;
	for (n = 0; made && n <= ARRAY_SIZE(steps); n++) {
		ret = round_of(run, e, out, &made);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(steps); i++)
		if (out[i].refused &&
		    present(refs_fsck_eng_report(e), &steps[i]))
			say(run, "Not repaired: %s\n", out[i].why);
	return 0;
}

/* FR-040: new, for the owner only, and on the disk before the first write */
static int save_undo(const struct refs_fsck_run *run, struct refs_fsck_eng *e)
{
	struct refs_undo *u;
	char *dir, *slash;
	int fd, dfd, ret;

	ret = refs_fsck_eng_undo(e, RUN_LIMIT, &u);
	if (ret)
		return ret;
	fd = open(run->undo_file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
		  O_NOFOLLOW, 0600);
	if (fd < 0) {
		ret = -errno;
		refs_undo_free(u);
		return ret;
	}
	ret = refs_undo_save(u, fd);
	refs_undo_free(u);
	if (close(fd) && !ret)
		ret = -errno;
	if (ret) {
		unlink(run->undo_file);
		return ret;
	}
	/* its name too */
	dir = strdup(run->undo_file);
	if (!dir)
		return -ENOMEM;
	slash = strrchr(dir, '/');
	if (slash)
		slash[slash == dir] = 0;
	dfd = open(slash ? dir : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ret = dfd < 0 || fsync(dfd) ? -errno : 0;
	if (dfd >= 0)
		close(dfd);
	free(dir);
	return ret;
}

static int finish(const struct refs_fsck_run *run, struct refs_fsck_eng *e)
{
	const struct refs_strict_report *r = refs_fsck_eng_report(e);
	int left = r->errors ? REFS_FSCK_EXIT_LEFT : 0, ret;

	if (!refs_fsck_eng_steps(e)) {
		say(run, "Nothing was written.\n");
		return left;
	}
	if (refs_fsck_eng_copies(e)) {
		say(run, "On ReFS 1.x nothing else can be repaired while ");
		say(run, "a superblock or a checkpoint is bad. Nothing was written.\n");
		return left;
	}
	if (run->undo_file) {
		ret = save_undo(run, e);
		if (ret) {
			say(run, "The undo file %s cannot be written: %s. Nothing was repaired.\n",
			    run->undo_file, strerror(-ret));
			return REFS_FSCK_EXIT_ERROR;
		}
	}
	ret = refs_fsck_eng_write(e, run->dev);
	if (ret) {
		say(run, "Writing the repair failed: %s.\n", strerror(-ret));
		if (run->undo_file)
			say(run, "The volume may hold a part of it. Take it back with --undo %s\n",
			    run->undo_file);
		return REFS_FSCK_EXIT_ERROR;
	}
	if (run->undo_file)
		say(run, "Repaired. To take it back, before the volume is used again: --undo %s\n",
		    run->undo_file);
	else
		say(run, "Repaired.\n");
	say(run, "Errors left: %u, warnings left: %u.\n", r->errors,
	    r->warnings);
	return REFS_FSCK_EXIT_FIXED | left;
}

/**
 * refs_fsck_repair() - find, ask, repair in memory, save the undo file, write
 * @run: the run; @run->dev is writable and held exclusively
 *
 * Nothing is written before all answers are given and every step passed
 * its checks. A cancelled run writes nothing.
 *
 * Return: the exit code, REFS_FSCK_EXIT_*.
 */
int refs_fsck_repair(const struct refs_fsck_run *run)
{
	struct refs_volume *vol = NULL;
	struct refs_fsck_eng *e = NULL;
	int ret = start(run, &e), code;

	if (ret == -ECANCELED)
		goto cancel;
	if (!ret)
		ret = unclean(run, e);
	if (ret == -ECANCELED)
		goto cancel;
	if (!ret)
		ret = refs_volume_open(refs_fsck_eng_dev(e), NULL, &vol);
	if (ret) {
		say(run, "The volume cannot be opened: %s. Nothing was written.\n",
		    refs_tool_errtext(ret));
		refs_fsck_eng_free(e);
		return REFS_FSCK_EXIT_ERROR;
	}
	code = refs_fsck_report(run->out, vol, refs_fsck_eng_report(e),
				REFS_FSCK_REPAIRING, run->quiet);
	refs_volume_close(vol);
	if (refs_fsck_eng_barred(e)) {
		say(run, "This volume cannot be repaired: %s. Nothing was written.\n",
		    refs_fsck_eng_barred(e));
		refs_fsck_eng_free(e);
		return code;
	}
	ret = try_steps(run, e);
	if (ret == -ECANCELED)
		goto cancel;
	if (ret) {
		say(run, "The repair stopped: %s. Nothing was written.\n",
		    refs_tool_errtext(ret));
		code = REFS_FSCK_EXIT_ERROR;
	} else {
		code = finish(run, e);
	}
	refs_fsck_eng_free(e);
	return code;
cancel:
	say(run, "Cancelled. Nothing was written.\n");
	refs_fsck_eng_free(e);
	return REFS_FSCK_EXIT_CANCEL;
}

/**
 * refs_fsck_unrepair() - put the blocks of an undo file back
 * @run: the run; @run->undo_file is read
 *
 * Refused when the device holds anything but the repair, its state before,
 * or a mix of the two (FR-042).
 *
 * Return: the exit code, REFS_FSCK_EXIT_*.
 */
int refs_fsck_unrepair(const struct refs_fsck_run *run)
{
	enum refs_undo_state st;
	struct refs_undo *u;
	int fd, ret;
	u64 bad = 0;

	fd = open(run->undo_file, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		say(run, "%s: %s\n", run->undo_file, strerror(errno));
		return REFS_FSCK_EXIT_ERROR;
	}
	ret = refs_undo_load(fd, RUN_LIMIT, &u);
	close(fd);
	if (ret) {
		say(run, "%s is not a whole undo file of fsck.refs. Nothing was written.\n",
		    run->undo_file);
		return REFS_FSCK_EXIT_ERROR;
	}
	ret = refs_undo_state(u, run->dev, &st, &bad);
	if (!ret && st == REFS_UNDO_OTHER) {
		say(run, "This is another volume, or it was used since the repair ");
		say(run, "(at byte %llu). Nothing was written.\n",
		    (unsigned long long)bad);
		refs_undo_free(u);
		return REFS_FSCK_EXIT_ERROR;
	}
	if (!ret && st == REFS_UNDO_NONE) {
		say(run, "The volume is already as it was before the repair.\n");
		refs_undo_free(u);
		return REFS_FSCK_EXIT_OK;
	}
	if (!ret)
		ret = refs_undo_apply(u, run->dev);
	refs_undo_free(u);
	if (ret) {
		say(run, "Taking the repair back failed: %s. The undo file can be used again.\n",
		    strerror(-ret));
		return REFS_FSCK_EXIT_ERROR;
	}
	say(run, "The volume is as it was before the repair.\n");
	return REFS_FSCK_EXIT_OK;
}
