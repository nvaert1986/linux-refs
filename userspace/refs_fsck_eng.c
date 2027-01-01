// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_eng.c - the repair engine of fsck.refs (spec 058 FR-020 to
 * FR-023). Userspace only.
 *
 * A step writes to a recording device over an overlay in memory. The result
 * is opened afresh, checked by the strict checker and compared with the
 * list of files from before; only then the step is kept, and the next one
 * is stacked on it. Nothing reaches the device until refs_fsck_eng_write(),
 * which sends the recorded writes and flushes in their own order: the write
 * core's order, so that a power cut leaves the volume as before or after a
 * commit.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_fsck.h"
#include "refs_replay.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "refs_wgate.h"

#define STEPS_MAX	32U
#define BLK		REFS_UNDO_BLK

struct layer {
	struct refs_dev *ovl;
	struct refs_wdev *rec;
};

/**
 * struct refs_fsck_eng - the state of a repair
 * @dev: the device; only read here
 * @limit: the most bytes of changed blocks per step
 * @l: the steps kept, each on the one before
 * @n: their number
 * @list: the files before the first step
 * @rep: the findings after the last step kept
 * @allow: what the steps kept may have changed in the list
 * @barred: why the writer does not take this volume; empty: it does
 * @copies: @barred may be only the bad copies that are in @rep (1.x)
 */
struct refs_fsck_eng {
	struct refs_dev *dev;
	u64 limit;
	struct layer l[STEPS_MAX];
	u32 n;
	struct refs_fsck_list list;
	struct refs_strict_report rep;
	unsigned int allow;
	char barred[REFS_WGATE_MSG_LEN];
	bool copies;
};

/* The copies the writer wants whole on 1.x before it looks at the rest */
enum { COPIES = 1U << REFS_CLS_SUPB | 1U << REFS_CLS_CKPT };

static struct refs_dev *top(const struct refs_fsck_eng *e)
{
	return e->n ? e->l[e->n - 1].ovl : e->dev;
}

/**
 * refs_fsck_eng_dev() - the volume as the steps kept leave it
 * @e: the engine
 *
 * Return: the device, for reading; valid until the next step.
 */
struct refs_dev *refs_fsck_eng_dev(const struct refs_fsck_eng *e)
{
	return top(e);
}

static void drop(struct layer *l)
{
	if (l->rec)
		refs_wdev_free(l->rec);
	if (l->ovl)
		refs_dev_put(l->ovl);
	memset(l, 0, sizeof(*l));
}

/*
 * The writer's gate (FR-025): what it does not know, or was not shut down
 * cleanly, bars every repair; a table it cannot read is damage and does
 * not: that may be just what a step repairs.
 */
static int gate(struct refs_volume *vol, char *barred, size_t len)
{
	int ret;

	barred[0] = 0;
	/* 1.x: a mount writes to it, a repair wants it finished (FR-051) */
	if (vol->vbr.v1x && vol->ck.unclean) {
		snprintf(barred, len, "volume not shut down cleanly");
		return 0;
	}
	ret = refs_wgate_mount(vol, REFS_WGATE_RW, barred, len);
	if (ret == -EROFS || ret == -EOPNOTSUPP) {
		if (!barred[0])
			snprintf(barred, len, "not supported for writing (%d)",
				 ret);
		return 0;
	}
	barred[0] = 0;
	return ret == -ENOMEM ? ret : 0;
}

/*
 * On 1.x the writer refuses a volume for one bad superblock or checkpoint
 * (spec 057 FR-006, FR-007), on 3.x it writes them again itself. Such a
 * volume may have these repaired; what else is wrong with it shows after. A
 * torn checkpoint may also come from a power cut: with an active change
 * journal it stays as it is (FR-051).
 */
static bool only_copies(struct refs_volume *vol,
			const struct refs_strict_report *r)
{
	char msg[REFS_WGATE_MSG_LEN];
	u32 i;

	if (!vol->vbr.v1x || vol->ck.unclean ||
	    refs_wgate_unclean(vol, 0, msg, sizeof(msg)))
		return false;
	for (i = 0; i < r->n; i++)
		if (r->f[i].sev != REFS_STRICT_INFO &&
		    COPIES & 1U << r->f[i].at.cls)
			return true;
	return false;
}

/*
 * Open the volume on @dev: the findings, the list of files, and whether the
 * writer takes it
 */
static int look(struct refs_dev *dev, struct refs_strict_report *r,
		struct refs_fsck_list *l, char *barred, size_t len,
		bool *copies)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	int ret;

	ret = refs_volume_open(dev, &oo, &vol);
	if (ret)
		return ret;
	ret = refs_fsck_look(vol, r);
	if (!ret)
		ret = refs_fsck_list_make(vol, l);
	if (!ret)
		ret = gate(vol, barred, len);
	if (!ret)
		*copies = barred[0] && only_copies(vol, r);
	refs_volume_close(vol);
	return ret;
}

/* Record what @st writes on a new layer @l over @below */
static int record(struct refs_dev *below, u64 limit,
		  const struct refs_fsck_step *st, struct layer *l)
{
	int ret = refs_rovl_create(below, false, limit, &l->ovl);

	if (!ret)
		ret = refs_wdev_create(l->ovl, &l->rec);
	return ret ? ret : st->fix(&l->rec->dev, st->ctx);
}

/**
 * refs_fsck_eng_new() - take the state before any repair
 * @dev: the volume's device; read access is enough
 * @limit: the most bytes of changed blocks a step may have (memory)
 * @first: NULL, or for a volume that cannot be opened the step that makes
 *	it readable (the boot sector): there is nothing to compare it with,
 *	so it has to prove itself what it writes
 * @out: result, refs_fsck_eng_free()
 *
 * Return: 0, -ENOMEM, or the error of @first, the open or the check.
 */
int refs_fsck_eng_new(struct refs_dev *dev, u64 limit,
		      const struct refs_fsck_step *first,
		      struct refs_fsck_eng **out)
{
	struct refs_fsck_eng *e = calloc(1, sizeof(*e));
	int ret = 0;

	if (!e)
		return -ENOMEM;
	e->dev = dev;
	e->limit = limit;
	if (first) {
		struct layer l = {};

		ret = record(dev, limit, first, &l);
		if (!ret && refs_wdev_nevents(l.rec))
			e->l[e->n++] = l;
		else
			drop(&l);
	}
	if (!ret)
		ret = look(top(e), &e->rep, &e->list, e->barred,
			   sizeof(e->barred), &e->copies);
	if (ret) {
		refs_fsck_eng_free(e);
		return ret;
	}
	*out = e;
	return 0;
}

/**
 * refs_fsck_eng_base() - make a step and start again from its result
 * @e: the engine
 * @st: a step that may change files (the replay of the log): the lists of
 *	before and after are not compared, it has to prove itself what it
 *	writes
 * @done: set when it was kept: it wrote something and the writer takes the
 *	result
 *
 * Return: 0, -ENOMEM, -EINVAL after too many steps, or the error of the
 * step or of the look at its result; the engine is as before then.
 */
int refs_fsck_eng_base(struct refs_fsck_eng *e, const struct refs_fsck_step *st,
		       bool *done)
{
	struct refs_strict_report r = { .log_area = e->rep.log_area };
	char barred[REFS_WGATE_MSG_LEN];
	struct refs_fsck_list list = {};
	bool copies = false;
	struct layer l = {};
	int ret;

	*done = false;
	if (e->n == STEPS_MAX)
		return -EINVAL;
	ret = record(top(e), e->limit, st, &l);
	if (!ret && refs_wdev_nevents(l.rec)) {
		ret = look(l.ovl, &r, &list, barred, sizeof(barred), &copies);
		*done = !ret && (!barred[0] || copies);
	}
	if (!*done) {
		refs_fsck_list_free(&list);
		refs_strict_free(&r);
		drop(&l);
		return ret;
	}
	refs_fsck_list_free(&e->list);
	refs_strict_free(&e->rep);
	e->list = list;
	e->rep = r;
	memcpy(e->barred, barred, sizeof(barred));
	e->copies = copies;
	e->l[e->n++] = l;
	return 0;
}

/**
 * refs_fsck_eng_free() - drop everything
 * @e: may be NULL
 */
void refs_fsck_eng_free(struct refs_fsck_eng *e)
{
	if (!e)
		return;
	while (e->n)
		drop(&e->l[--e->n]);
	refs_fsck_list_free(&e->list);
	refs_strict_free(&e->rep);
	free(e);
}

/**
 * refs_fsck_eng_report() - the findings after the steps kept so far
 * @e: the engine
 *
 * Return: the report; valid until the next refs_fsck_eng_try().
 */
const struct refs_strict_report *
refs_fsck_eng_report(const struct refs_fsck_eng *e)
{
	return &e->rep;
}

/**
 * refs_fsck_eng_steps() - number of steps kept
 * @e: the engine
 *
 * Return: the number.
 */
u32 refs_fsck_eng_steps(const struct refs_fsck_eng *e)
{
	return e->n;
}

/**
 * refs_fsck_eng_barred() - why no repair is possible on this volume
 * @e: the engine
 *
 * Return: the writer's reason (an unknown version, feature or table, or a
 * volume not shut down cleanly), or NULL when repairs are possible. On 1.x
 * bad superblocks and checkpoints hide the reason until they are repaired;
 * refs_fsck_eng_write() refuses as long as they are not.
 */
const char *refs_fsck_eng_barred(const struct refs_fsck_eng *e)
{
	return e->barred[0] && !e->copies ? e->barred : NULL;
}

/**
 * refs_fsck_eng_copies() - are there 1.x copies left that have to be right
 * @e: the engine
 *
 * Return: true while refs_fsck_eng_write() refuses for them.
 */
bool refs_fsck_eng_copies(const struct refs_fsck_eng *e)
{
	return e->copies;
}

static bool had(const struct refs_strict_report *r,
		const struct refs_strict_finding *f)
{
	u32 i;

	for (i = 0; i < r->n; i++)
		if (r->f[i].sev == f->sev && !strcmp(r->f[i].check, f->check) &&
		    !strcmp(r->f[i].text, f->text))
			return true;
	return false;
}

/* The chosen findings are gone and there is no new one */
static bool better(const struct refs_strict_report *was,
		   const struct refs_strict_report *now, u32 classes,
		   char *why, size_t len)
{
	u32 i;

	for (i = 0; i < now->n; i++) {
		const struct refs_strict_finding *f = &now->f[i];
		bool chosen = f->at.cls && (classes & (1U << f->at.cls));

		/* what the total of a list counts is in the list */
		if (f->sev == REFS_STRICT_INFO || f->at.total ||
		    (!chosen && had(was, f)))
			continue;
		snprintf(why, len, "%s: %s %s", chosen ? "still there" : "new",
			 f->check, f->text);
		return false;
	}
	/* more than the report could list; a total may become a warning */
	if (now->errors > was->errors ||
	    now->errors + now->warnings > was->errors + was->warnings) {
		snprintf(why, len, "more findings than before (%u and %u)",
			 now->errors, now->warnings);
		return false;
	}
	return true;
}

/* Check the step on @l; 0: right, 1: not (@why), or an error */
static int judge(struct refs_fsck_eng *e, struct layer *l,
		 const struct refs_fsck_step *st, char *why, size_t len)
{
	struct refs_strict_report r = { .log_area = e->rep.log_area };
	struct refs_fsck_list list = {};
	char barred[REFS_WGATE_MSG_LEN];
	bool copies = false;
	int ret;

	ret = look(l->ovl, &r, &list, barred, sizeof(barred), &copies);
	if (ret == -ENOMEM)
		goto out;
	if (ret) {
		snprintf(why, len, "the result cannot be read (%d)", ret);
		ret = 1;
		goto out;
	}
	if (barred[0] && !copies) {
		snprintf(why, len, "the result is not supported: %s", barred);
		ret = 1;
		goto out;
	}
	ret = !better(&e->rep, &r, st->classes, why, len) ||
	      !refs_fsck_list_same(&e->list, &list, e->allow | st->allow, why,
				   len);
	if (!ret) {
		refs_strict_free(&e->rep);
		e->rep = r;
		memcpy(e->barred, barred, sizeof(barred));
		e->copies = copies;
		memset(&r, 0, sizeof(r));
	}
out:
	refs_fsck_list_free(&list);
	refs_strict_free(&r);
	return ret;
}

/**
 * refs_fsck_eng_try() - make one step in memory and check it
 * @e: the engine
 * @st: the step
 * @res: what became of it
 * @why: with REFS_FSCK_REFUSED the reason
 * @len: room in @why
 *
 * Return: 0, -ENOMEM, or -EINVAL after too many steps; the steps kept
 * before stay as they are.
 */
int refs_fsck_eng_try(struct refs_fsck_eng *e, const struct refs_fsck_step *st,
		      enum refs_fsck_try *res, char *why, size_t len)
{
	struct layer l = {};
	int ret;

	*res = REFS_FSCK_REFUSED;
	if (e->n == STEPS_MAX)
		return -EINVAL;
	if (e->barred[0] && (!e->copies || st->classes & ~COPIES)) {
		snprintf(why, len, "no repair on this volume: %s", e->barred);
		return 0;
	}
	ret = record(top(e), e->limit, st, &l);
	if (ret == -ENOMEM)
		goto out;
	if (ret) {
		if (ret == -EBUSY)
			snprintf(why, len,
				 "%s could not be repaired: not every owner of clusters is known",
				 st->name);
		else
			snprintf(why, len, "%s could not be repaired (%d)",
				 st->name, ret);
		ret = 0;
		goto out;
	}
	if (!refs_wdev_nevents(l.rec)) {
		*res = REFS_FSCK_NOTHING;
		goto out;
	}
	ret = judge(e, &l, st, why, len);
	if (ret) {
		ret = ret < 0 ? ret : 0;
		goto out;
	}
	e->allow |= st->allow;
	e->l[e->n++] = l;
	memset(&l, 0, sizeof(l));
	*res = REFS_FSCK_DONE;
out:
	drop(&l);
	return ret;
}

struct keep {
	struct refs_fsck_eng *e;
	struct refs_undo *u;
	struct refs_dev *dev;
	u8 a[BLK];
};

/* A block of one of the layers: the last content is the new one */
static int keep_block(void *ctx, u64 off, const u8 *data)
{
	struct keep *k = ctx;
	int ret;

	(void)data;
	ret = refs_dev_read(top(k->e), off, k->a, BLK);
	if (!ret)
		ret = refs_undo_add(k->u, off, k->a, false);
	return ret == -EEXIST ? 0 : ret;
}

static int keep_witness(struct keep *k, u64 off)
{
	int ret;

	off -= off % BLK;
	ret = refs_dev_read(top(k->e), off, k->a, BLK);
	if (!ret)
		ret = refs_undo_add(k->u, off, k->a, true);
	return ret == -EEXIST ? 0 : ret;
}

/*
 * What tells that the volume was used since: the boot sector, the first
 * superblock and both checkpoints
 */
static int witnesses(struct keep *k)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	u64 bs;
	int ret, i;

	ret = refs_volume_open(top(k->e), &oo, &vol);
	if (ret)
		return ret;
	/* what they are counted in */
	bs = vol->vbr.v1x ? REFS_V1X_BLOCK_SIZE : vol->vbr.cluster_size;
	ret = keep_witness(k, 0);
	if (!ret)
		ret = keep_witness(k, vol->sb.lcn * bs);
	for (i = 0; !ret && i < 2; i++)
		ret = keep_witness(k, vol->sb.ckpt_lcn[i] * bs);
	refs_volume_close(vol);
	return ret;
}

/* Play the writes and keep every content that is not the last one */
static int betweens(struct keep *k)
{
	struct refs_dev *sim;
	u32 i, j;
	int ret;

	ret = refs_rovl_create(k->e->dev, false, k->e->limit * k->e->n, &sim);
	if (ret)
		return ret;
	for (i = 0; !ret && i < k->e->n; i++) {
		const struct refs_wdev *w = k->e->l[i].rec;

		for (j = 0; !ret && j < refs_wdev_nevents(w); j++) {
			const struct refs_wev *v = refs_wdev_event(w, j);
			u8 b[BLK];
			u64 off;

			if (v->kind != REFS_WEV_WRITE)
				continue;
			ret = refs_dev_write(sim, v->off, refs_wdev_data(w, v),
					     v->len);
			for (off = v->off - v->off % BLK;
			     !ret && off < v->off + v->len; off += BLK) {
				ret = refs_dev_read(sim, off, b, BLK);
				if (!ret)
					ret = refs_dev_read(top(k->e), off,
							    k->a, BLK);
				if (!ret && memcmp(k->a, b, BLK))
					ret = refs_undo_add_mid(k->u, off, b);
			}
		}
	}
	refs_dev_put(sim);
	return ret;
}

/**
 * refs_fsck_eng_undo() - the undo file of all steps kept (FR-040)
 * @e: the engine
 * @limit: the most bytes of old content
 * @out: result, for refs_undo_save(); refs_undo_free()
 *
 * Return: 0, -EINVAL without a step, -EFBIG past @limit, -ENOMEM or the
 * error of a read.
 */
int refs_fsck_eng_undo(struct refs_fsck_eng *e, u64 limit,
		       struct refs_undo **out)
{
	struct keep k = { .e = e };
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	u32 i;
	int ret;

	if (!e->n)
		return -EINVAL;
	ret = refs_volume_open(top(e), &oo, &vol);
	if (ret)
		return ret;
	ret = refs_undo_new(e->dev, vol->vbr.serial, limit, &k.u);
	refs_volume_close(vol);
	for (i = 0; !ret && i < e->n; i++)
		ret = refs_rovl_each(e->l[i].ovl, keep_block, &k);
	if (!ret)
		ret = witnesses(&k);
	if (!ret)
		ret = betweens(&k);
	if (ret) {
		refs_undo_free(k.u);
		return ret;
	}
	*out = k.u;
	return 0;
}

/* A block on the device is what the check was made on */
static int same_block(void *ctx, u64 off, const u8 *data)
{
	struct keep *k = ctx;
	u8 b[BLK];
	int ret;

	(void)data;
	ret = refs_dev_read(k->dev, off, b, BLK);
	if (!ret)
		ret = refs_dev_read(top(k->e), off, k->a, BLK);
	return ret ? ret : memcmp(b, k->a, BLK) ? -EIO : 0;
}

/**
 * refs_fsck_eng_write() - write all steps kept to the device
 * @e: the engine
 * @dev: the same device, writable; the undo file must be on disk (FR-040)
 *
 * The writes and flushes go out in the order they were made in, then what
 * was written is read back.
 *
 * Return: 0, -EINVAL without a step or for a device of another size, -EROFS
 * while a copy of 1.x is still bad (refs_fsck_eng_copies()), or
 * the first error; the device may then hold a part of the repair.
 */
int refs_fsck_eng_write(struct refs_fsck_eng *e, struct refs_dev *dev)
{
	struct keep k = { .e = e, .dev = dev };
	u32 i, j;
	int ret = 0;

	if (!e->n || dev->size != e->dev->size)
		return -EINVAL;
	if (e->copies)
		return -EROFS;
	for (i = 0; !ret && i < e->n; i++) {
		const struct refs_wdev *w = e->l[i].rec;

		for (j = 0; !ret && j < refs_wdev_nevents(w); j++) {
			const struct refs_wev *v = refs_wdev_event(w, j);

			if (v->kind == REFS_WEV_FLUSH)
				ret = refs_dev_flush(dev);
			else
				ret = refs_dev_write(dev, v->off,
						     refs_wdev_data(w, v),
						     v->len);
		}
	}
	if (!ret)
		ret = refs_dev_flush(dev);
	for (i = 0; !ret && i < e->n; i++)
		ret = refs_rovl_each(e->l[i].ovl, same_block, &k);
	return ret;
}
