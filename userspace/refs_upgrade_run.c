// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_run.c - the run of refs-upgrade (spec 043 block G, FR-021 to
 * FR-026): the plan (classification, the gate, the checks, the change
 * list), then the write order of FR-022, each line ending with a flush
 * that must succeed:
 *
 *   1. the step's new pages to free clusters (schema rows, row 0x520 of
 *      objects 0x500/0x501, the object table roots, a restarted journal's
 *      ID, table 0x21 and the container table), through the write core's
 *      commit: copy-on-write, checksums, allocator rows, then the flush;
 *   2. (no log change before the version change: F-WR-126 "Order" puts
 *      the control blocks after the VBR);
 *   3. the VBR at sector 0 (U1: first the copy in the last sector), flush;
 *      then, on a step that starts a new log (U2, U3), both log control
 *      blocks, flush (F-WR-126 "Order" (1), (2));
 *   4. checkpoint A of the target form into the older slot, naming the
 *      new log's position, flush;
 *   5. checkpoint B, the same roots, into the other slot, flush;
 *   6. (nothing after: the log is written in line 3).
 *
 * Lines 1 to 4 are one commit of the write core: the transaction's control
 * block hook (called after the flush of the pages, before the checkpoint)
 * runs line 3, and its checkpoint hook builds checkpoint A with
 * refs_wckpt_convert(). Line 5 is refs_wckpt_twin() of A.
 *
 * The resume (FR-024): a half-done volume is finished from where it is;
 * HALF_VBR runs the whole step again with the source version's rules (the
 * pages line 1 wrote before are free: no checkpoint names them, F-WR-040),
 * the VBR copies already at the target are left as they are; when
 * checkpoint A was torn, the newest source checkpoint first goes into its
 * slot again (repair_pair()); HALF_CK writes line 5 only. Nothing is
 * written in place but the VBR copies and the checkpoint slots (FR-025).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/time.h>

#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_upgrade.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wformat.h"
#include "refs_wupg.h"
#include "refs_wver.h"

/* What the commit's hooks need */
struct upg_ctx {
	struct refs_dev *dev;
	const struct refs_upg_step *s;
	const struct refs_upg_opts *o;
	const struct refs_vbr *v;
	u32 *lines_done;
	u8 *ck_a;
	u64 ck_a_lcn;
	bool ck_a_built;
	int stopped;
	const struct refs_upg_newlog *lg;
	bool usn_zero;
};

/* FILETIME of 1970-01-01 */
#define UPG_FILETIME_UNIX	116444736000000000ULL

/**
 * refs_upg_filetime() - the time of the upgrade as a FILETIME
 * @o: the options: the hidden --time wins
 *
 * Return: the FILETIME (100 ns units since 1601, UTC).
 */
u64 refs_upg_filetime(const struct refs_upg_opts *o)
{
	struct timeval tv;

	if (o && o->have_time)
		return o->filetime;
	gettimeofday(&tv, NULL);
	return UPG_FILETIME_UNIX + (u64)tv.tv_sec * 10000000ULL +
	       (u64)tv.tv_usec * 10ULL;
}

/* -ECANCELED: --stop-after ended the run on purpose after a line's flush */
#define UPG_STOP	(-ECANCELED)

/* The container size an upgrade of a 3.1 or 3.2 volume writes (F-WR-086) */
#define UPG_CONT_SIZE	0x4000000ULL

/*
 * Line 3: the minor version of one VBR copy (and the container size from
 * 3.1 and 3.2, in the same sector: spec 048 T013), unless it holds the
 * target already (a second run after line 3)
 */
static int vbr_copy(struct refs_dev *dev, const struct refs_vbr *v, u64 off,
		    const struct refs_upg_step *s)
{
	u8 from = s->from, to = s->to;
	u8 *sec = calloc(1, v->sector_size);
	int ret;

	if (!sec)
		return -ENOMEM;
	ret = refs_dev_read(dev, off, sec, v->sector_size);
	if (!ret && sec[REFS_VBR_MINOR_OFF] == to)
		goto out;
	if (!ret && sec[REFS_VBR_MINOR_OFF] != from)
		ret = -EINVAL;
	if (!ret)
		ret = refs_wformat_vbr_upgrade(sec, v->sector_size, to,
					       s->vbr_cont_size ? UPG_CONT_SIZE : 0);
	if (!ret)
		ret = refs_dev_write(dev, off, sec, v->sector_size);
out:
	free(sec);
	return ret;
}

/* The commit's control block slot: lines 2 and 3 (after the line 1 flush) */
static int upg_ctl(void *ctx, u64 lsn)
{
	struct upg_ctx *u = ctx;
	int ret;

	*u->lines_done = REFS_UPG_LINE_PAGES;
	if (u->o->stop_after == REFS_UPG_LINE_PAGES) {
		u->stopped = REFS_UPG_LINE_PAGES;
		return UPG_STOP;
	}
	if (u->s->vbr_both) {
		/* F-VBR-026: the volume's last sector, before sector 0 */
		ret = vbr_copy(u->dev, u->v, (u->v->sectors - 1) * u->v->sector_size,
			       u->s);
		if (ret)
			return ret;
	}
	ret = vbr_copy(u->dev, u->v, 0, u->s);
	if (!ret)
		ret = refs_dev_flush(u->dev);
	/* the new log's control blocks after the VBR (F-WR-126 "Order") */
	if (!ret && u->lg)
		ret = refs_upg_log_write(u->dev, u->v, u->lg);
	if (ret)
		return ret;
	*u->lines_done = REFS_UPG_LINE_VBR;
	if (u->o->stop_after == REFS_UPG_LINE_VBR) {
		u->stopped = REFS_UPG_LINE_VBR;
		return UPG_STOP;
	}
	return 0;
}

/* The commit's checkpoint: line 4, the target form (FR-023) */
static int upg_ckpt(void *ctx, const struct refs_wtx *tx, u8 *out)
{
	struct upg_ctx *u = ctx;
	struct refs_wckpt_conv in = {};
	int ret;

	in.base = tx->base_buf;
	in.base_lcn = tx->base.lcn;
	in.slots[0] = tx->sb.ckpt_lcn[0];
	in.slots[1] = tx->sb.ckpt_lcn[1];
	in.target_lcn = tx->target_lcn;
	in.clock = tx->new_clock;
	in.alloc_clock = refs_le64(tx->base_buf + REFS_WCKPT_ALLOC_CLOCK_OFF) + 1;
	in.changed = tx->changed;
	in.roots = tx->roots;
	in.extra_roots = REFS_WUPG_ROOTS_EXTRA;
	in.form = u->s->ck_form;
	in.to_minor = u->s->to;
	in.flags = u->s->ck_flags;
	in.log_floor = tx->opts.log_floor;
	in.log_lsn = u->lg ? u->lg->new_pos : 0;
	in.usn_zero = u->usn_zero;
	ret = refs_wckpt_convert(tx->pc->v, &in, out);
	if (ret)
		return ret;
	memcpy(u->ck_a, out, tx->pc->v->cluster_size);
	u->ck_a_lcn = tx->target_lcn;
	u->ck_a_built = true;
	return 0;
}

/* The schema rows of the step, with F-WR-109's native 3.14 values */
static int schema_rows(const struct refs_upg_step *s, u32 cluster_size,
		       u8 *buf, size_t buflen, struct refs_wupg_row *out,
		       u32 *n)
{
	struct refs_mkfs_row rows[REFS_MKFS_SCHEMA_MAX];
	u32 cnt = 0, i, j;
	int ret;

	*n = 0;
	if (!s->nschema)
		return 0;
	ret = refs_mkfs_rows_schema(s->to, cluster_size, buf, buflen, rows, &cnt);
	if (ret)
		return ret;
	for (i = 0; i < s->nschema; i++) {
		for (j = 0; j < cnt; j++)
			if (rows[j].klen == 4 && refs_le32(rows[j].key) == s->schema_add[i])
				break;
		if (j == cnt)
			return -ENOENT;
		out[i].id = s->schema_add[i];
		out[i].val = rows[j].val;
		out[i].vlen = rows[j].vlen;
	}
	*n = s->nschema;
	return 0;
}

/*
 * A HALF_VBR volume whose older checkpoint slot does not parse (checkpoint
 * A torn): the newest source checkpoint goes into that slot again, clock
 * + 1, and is flushed, as the second copy of a clean dismount (F-WR-010),
 * so that the allocator can walk the older checkpoint for its hold (spec
 * 031) before line 1 runs again. Nothing it names changes.
 */
static int repair_pair(struct refs_upg_run *r, const struct refs_upg_class *c)
{
	struct refs_vbr v;
	u8 sec[REFS_VBR_SECTOR_SIZE], *a = NULL, *b = NULL;
	int ret;

	ret = refs_dev_read(r->dev, 0, sec, sizeof(sec));
	if (!ret)
		ret = refs_vbr_parse(sec, sizeof(sec), r->dev->size, false, &v);
	if (ret)
		return ret;
	v.minor = c->step->from;
	a = calloc(1, v.cluster_size);
	b = calloc(1, v.cluster_size);
	if (!a || !b) {
		ret = -ENOMEM;
		goto out;
	}
	ret = refs_read_cluster(r->dev, &v, c->ck[c->newest].lcn, a);
	if (!ret)
		ret = refs_wckpt_twin(&v, a, c->ck[c->newest].lcn,
				      c->ck[1 - c->newest].lcn, b);
	if (!ret)
		ret = refs_dev_write_clusters(r->dev, &v, c->ck[1 - c->newest].lcn,
					      b, 1);
	if (!ret)
		ret = refs_dev_flush(r->dev);
out:
	free(a);
	free(b);
	return ret;
}

/*
 * The step's other tree changes (F-WR-126 "Other tables", "An active
 * change journal"): row 0x520 of objects 0x500 and 0x501, a restarted
 * journal's ID (with @ns, whose upcase table orders object 0x520's rows
 * until the commit has written them), then the object table roots' fields
 * (after the last edit of the object table)
 */
static int other_tables(struct refs_volume *vol, struct refs_wtx *tx,
			const struct refs_upg_step *s,
			const struct refs_upg_opts *o, struct refs_ns *ns,
			char *err, size_t errlen)
{
	struct refs_object o500, o501, o520;
	int ret;

	ret = refs_obj_lookup(vol, 0x500, &o500);
	if (!ret)
		ret = refs_obj_lookup(vol, 0x501, &o501);
	if (!ret)
		ret = refs_wupg_volinfo(tx, &o500.root, &o501.root, s->from,
					s->to, s->vi_b0,
					s->vi_time ? refs_upg_filetime(o) : 0);
	if (ret) {
		snprintf(err, errlen, "row 0x520 of objects 0x500 and 0x501 cannot be changed (%d)",
			 ret);
		return ret;
	}
	if (ns) {
		ret = refs_obj_lookup(vol, 0x520, &o520);
		if (!ret)
			ret = refs_wupg_journal(tx, &o520.root, ns->upcase,
						refs_upg_filetime(o));
		if (ret) {
			snprintf(err, errlen, "the change journal cannot be restarted (%d)",
				 ret);
			return ret;
		}
	}
	if (s->objroot) {
		ret = refs_wupg_objroot(tx);
		if (ret) {
			snprintf(err, errlen, "the object table roots cannot be changed (%d)",
				 ret);
			return ret;
		}
	}
	return 0;
}

/*
 * Lines 1 to 5 on a SOURCE or HALF_VBR volume. With @half the VBR already
 * names the target: the transaction takes the source version's rules
 */
static int run_full(struct refs_upg_run *r, const struct refs_upg_step *s,
		    bool half, char *err, size_t errlen)
{
	struct refs_wtx_opts opts = { .payload = REFS_WCKPT_PL_KEEP };
	struct refs_wupg_row add[REFS_MKFS_SCHEMA_MAX];
	const struct refs_ver_rules *vr;
	struct refs_open_opts oo = {};
	struct refs_walloc_ops ops;
	struct refs_volume *vol = NULL;
	struct refs_upg_newlog *lg = NULL;
	struct refs_ns *ns = NULL;
	struct refs_log_info li;
	struct refs_alloc *al;
	struct refs_wtx *tx;
	struct upg_ctx u = {};
	u8 *sbuf = NULL, *b = NULL;
	bool jnl = false;
	u32 nadd = 0;
	int ret;

	al = calloc(1, sizeof(*al));
	tx = calloc(1, sizeof(*tx));
	sbuf = calloc(REFS_MKFS_SCHEMA_MAX, 0x100);
	lg = calloc(1, sizeof(*lg));
	if (!al || !tx || !sbuf || !lg) {
		ret = -ENOMEM;
		goto out;
	}
	ret = refs_volume_open(r->dev, &oo, &vol);
	if (ret) {
		snprintf(err, errlen, "the volume does not open (%d)", ret);
		goto out;
	}
	/* a half-done volume: the rules of the version its checkpoints have */
	if (half)
		vol->vbr.minor = s->from;
	u.ck_a = calloc(1, vol->vbr.cluster_size);
	b = calloc(1, vol->vbr.cluster_size);
	if (!u.ck_a || !b) {
		ret = -ENOMEM;
		goto out;
	}
	ret = refs_log_find(vol, &li);
	if (ret || !li.have_ctl) {
		snprintf(err, errlen, "the log control area cannot be read (%d)",
			 ret);
		ret = ret ? ret : -EIO;
		goto out;
	}
	if (s->log == REFS_UPG_LOG_NEW) {
		ret = refs_upg_log_plan(r->dev, vol, s, r->opts, lg, err, errlen);
		if (ret)
			goto out;
		u.lg = lg;
	}
	if (s->journal == REFS_UPG_JNL_RESTART) {
		ret = refs_upg_journal(vol, &jnl);
		if (ret) {
			snprintf(err, errlen, "the system directory cannot be read (%d)",
				 ret);
			goto out;
		}
		u.usn_zero = jnl;
		/* the system directory's order, until the commit wrote it */
		ret = jnl ? refs_ns_open(vol, &ns) : 0;
		if (ret) {
			snprintf(err, errlen, "the directory tree does not open (%d)",
				 ret);
			goto out;
		}
	}
	ret = refs_alloc_open(vol, NULL, al);
	if (ret) {
		snprintf(err, errlen, "the allocator does not open (%d)", ret);
		goto out;
	}
	/*
	 * table 0x21 and the container table as Windows migrates them; from
	 * 3.1 to 3.3 table 0x21's summary on every target (F-WR-126 U-9)
	 */
	al->upg.rows = s->cont_migrate;
	al->upg.status = s->cont_migrate;
	al->upg.cont_flags = s->cont_flags_to;
	al->upg.reserve = s->cont_reserve;
	al->upg.stationary = s->cont_stationary;
	al->upg.zones = s->from < 4;
	al->upg.fill_nc = s->fill_nc;
	al->upg.words314 = s->cont_migrate && s->cont_words314;
	refs_alloc_walloc_ops(&ops);
	u.dev = r->dev;
	u.s = s;
	u.o = r->opts;
	u.v = &vol->vbr;
	u.lines_done = &r->lines_done;
	/* a second run after the log line: the old log's position is the floor */
	opts.log_floor = u.lg && li.ctl_lsn[0] == lg->new_pos ? lg->old_pos :
			 li.ctl_lsn[0];
	opts.ctl = upg_ctl;
	opts.ctl_ctx = &u;
	opts.roots_extra = REFS_WUPG_ROOTS_EXTRA;
	opts.ckpt = upg_ckpt;
	opts.ckpt_ctx = &u;
	ret = refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb, &ops, al, &opts);
	if (ret) {
		snprintf(err, errlen, "the write transaction does not begin (%d)",
			 ret);
		goto out;
	}
	ret = schema_rows(s, vol->vbr.cluster_size, sbuf,
			  REFS_MKFS_SCHEMA_MAX * 0x100, add, &nadd);
	if (!ret)
		ret = refs_wupg_schema_add(tx, add, nadd);
	if (ret) {
		snprintf(err, errlen, "the schema rows cannot be added (%d)", ret);
		goto release;
	}
	ret = other_tables(vol, tx, s, r->opts, ns, err, errlen);
	if (ret)
		goto release;
	vr = refs_ver_rules(refs_wver_key(&vol->vbr));
	ret = refs_wtx_touch_required(tx, vr ? vr->roots : 0);
	if (!ret)
		ret = refs_wtx_commit(tx, true);
	if (ret == UPG_STOP && u.stopped)
		goto stop;
	if (ret) {
		snprintf(err, errlen, "writing line %u of the step failed (%d)",
			 r->lines_done + 1, ret);
		goto release;
	}
	r->lines_done = REFS_UPG_LINE_CKPT_A;
	if (r->opts->stop_after == REFS_UPG_LINE_CKPT_A)
		goto stop;
	/* line 5: the other slot, the same roots (F-WR-010) */
	{
		struct refs_vbr tv = vol->vbr;
		u64 b_lcn = u.ck_a_lcn == vol->sb.ckpt_lcn[0] ?
			    vol->sb.ckpt_lcn[1] : vol->sb.ckpt_lcn[0];

		tv.minor = s->to;
		ret = refs_wckpt_twin(&tv, u.ck_a, u.ck_a_lcn, b_lcn, b);
		if (!ret)
			ret = refs_dev_write_clusters(r->dev, &tv, b_lcn, b, 1);
		if (!ret)
			ret = refs_dev_flush(r->dev);
		if (ret) {
			snprintf(err, errlen, "writing line 5 of the step failed (%d)",
				 ret);
			goto release;
		}
	}
	r->lines_done = REFS_UPG_LINE_CKPT_B;
stop:
	ret = 0;
release:
	refs_wtx_release(tx);
	refs_alloc_release(al);
out:
	if (ns)
		refs_ns_close(ns);
	if (vol)
		refs_volume_close(vol);
	free(u.ck_a);
	free(b);
	free(sbuf);
	free(lg);
	free(tx);
	free(al);
	return ret;
}

/* Line 5 on a HALF_CK volume: the newest checkpoint into the other slot */
static int run_twin(struct refs_upg_run *r, const struct refs_upg_class *c,
		    char *err, size_t errlen)
{
	struct refs_vbr v;
	u8 *sec = NULL, *a = NULL, *b = NULL;
	u64 a_lcn, b_lcn;
	int ret;

	sec = calloc(1, REFS_VBR_SECTOR_SIZE);
	if (!sec)
		return -ENOMEM;
	ret = refs_dev_read(r->dev, 0, sec, REFS_VBR_SECTOR_SIZE);
	if (!ret)
		ret = refs_vbr_parse(sec, REFS_VBR_SECTOR_SIZE, r->dev->size, false,
				     &v);
	if (ret)
		goto out;
	a = calloc(1, v.cluster_size);
	b = calloc(1, v.cluster_size);
	if (!a || !b) {
		ret = -ENOMEM;
		goto out;
	}
	a_lcn = c->ck[c->newest].lcn;
	b_lcn = c->ck[1 - c->newest].lcn;
	ret = refs_read_cluster(r->dev, &v, a_lcn, a);
	if (!ret)
		ret = refs_wckpt_twin(&v, a, a_lcn, b_lcn, b);
	if (!ret)
		ret = refs_dev_write_clusters(r->dev, &v, b_lcn, b, 1);
	if (!ret)
		ret = refs_dev_flush(r->dev);
	if (!ret)
		r->lines_done = REFS_UPG_LINE_CKPT_B;
	else
		snprintf(err, errlen, "writing line 5 of the step failed (%d)", ret);
out:
	free(sec);
	free(a);
	free(b);
	return ret;
}

/*
 * HALF_BAK: the backup VBR of a cut Windows upgrade (F-WR-126 U-1 (7):
 * Server 2019 leaves it at the source version, so the tool writes it)
 */
static int run_backup(struct refs_upg_run *r, const struct refs_upg_class *c,
		      char *err, size_t errlen)
{
	struct refs_vbr v;
	u8 *sec;
	int ret;

	sec = calloc(1, REFS_VBR_SECTOR_SIZE);
	if (!sec)
		return -ENOMEM;
	ret = refs_dev_read(r->dev, 0, sec, REFS_VBR_SECTOR_SIZE);
	if (!ret)
		ret = refs_vbr_parse(sec, REFS_VBR_SECTOR_SIZE, r->dev->size, false,
				     &v);
	if (!ret)
		ret = vbr_copy(r->dev, &v, (v.sectors - 1) * v.sector_size,
			       c->step);
	if (!ret)
		ret = refs_dev_flush(r->dev);
	if (!ret)
		r->lines_done = REFS_UPG_LINE_VBR;
	else
		snprintf(err, errlen, "writing the backup VBR failed (%d)", ret);
	free(sec);
	return ret;
}

/**
 * refs_upg_final_check() - the strict checker on the result (FR-026)
 * @dev: the device (the volume is opened afresh, read-only)
 * @sr: gets the report (zeroed first); release with refs_strict_free()
 *
 * Return: 0 when the check ran, or the error of the open or the checker.
 */
int refs_upg_final_check(struct refs_dev *dev, struct refs_strict_report *sr)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	int ret;

	memset(sr, 0, sizeof(*sr));
	ret = refs_volume_open(dev, &oo, &vol);
	if (ret)
		return ret;
	ret = refs_strict_run(vol, sr);
	refs_volume_close(vol);
	return ret;
}

/**
 * refs_upg_plan() - everything before the first write (FR-002, FR-003,
 *	FR-008 to FR-016, FR-024, FR-030)
 * @dev: the volume's device (read access is enough)
 * @o: the options
 * @rodev: the device cannot be written
 * @c: gets the classification
 * @out: gets the change list (and the strict checker's warnings)
 * @outlen: room in @out
 * @err: gets the refusal
 * @errlen: room in @err
 *
 * Return: REFS_UPG_EXIT_OK when the step (or the rest of a half-done one)
 * would run, also for a volume that is upgraded already (@c->state
 * TARGET: nothing to do); REFS_UPG_EXIT_REFUSED or REFS_UPG_EXIT_IO with
 * @err set.
 */
int refs_upg_plan(struct refs_dev *dev, const struct refs_upg_opts *o,
		  bool rodev, struct refs_upg_class *c, char *out,
		  size_t outlen, char *err, size_t errlen)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol = NULL;
	char *warn = NULL;
	size_t at;
	int ret;

	if (outlen)
		out[0] = 0;
	ret = refs_upg_classify(dev, o->to, c);
	if (ret) {
		snprintf(err, errlen, "cannot read the volume (%d)", ret);
		return REFS_UPG_EXIT_IO;
	}
	switch (c->state) {
	case REFS_UPG_OTHER:
		snprintf(err, errlen, "%s; nothing was written", c->text);
		return REFS_UPG_EXIT_REFUSED;
	case REFS_UPG_TARGET:
		snprintf(out, outlen, "already 3.%u: %s; nothing to do\n", o->to,
			 c->text);
		return REFS_UPG_EXIT_OK;
	default:
		break;
	}
	ret = refs_volume_open(dev, &oo, &vol);
	if (ret) {
		snprintf(err, errlen, "the volume does not open (%d); nothing was written",
			 ret);
		return REFS_UPG_EXIT_IO;
	}
	at = 0;
	/*
	 * the checks of the source first, so that a volume the step could
	 * never take says why, then the gate of the open format questions
	 */
	if (c->state == REFS_UPG_SOURCE) {
		warn = calloc(1, 4096);
		if (!warn) {
			ret = REFS_UPG_EXIT_IO;
			goto out;
		}
		ret = refs_upg_checks(vol, c->step, rodev, warn, 4096, err, errlen);
		if (ret)
			goto out;
	}
	if (refs_upg_ready(c->step, vol, err, errlen)) {
		ret = REFS_UPG_EXIT_REFUSED;
		goto out;
	}
	if (c->state != REFS_UPG_SOURCE) {
		at = snprintf(out, outlen,
			      "%s: a second run finishes it (%s)\n",
			      c->text, c->state == REFS_UPG_HALF_CK ?
			      "line 5: the second checkpoint" :
			      c->state == REFS_UPG_HALF_BAK ?
			      "the backup VBR at the volume's last sector" :
			      "lines 1 to 5: pages, checkpoints");
	}
	if (at < outlen)
		refs_upg_changes(c->step, c, vol, out + at, outlen - at);
	if (warn && warn[0]) {
		at = strnlen(out, outlen);
		if (at < outlen)
			snprintf(out + at, outlen - at, "%s", warn);
	}
	ret = REFS_UPG_EXIT_OK;
out:
	free(warn);
	refs_volume_close(vol);
	return ret;
}

/**
 * refs_upg_apply() - write the step (or its rest) on a planned volume
 * @r: the run: the writable device, the options; gets the lines done and
 *	the state the volume is in at the end
 * @c: the classification of refs_upg_plan()
 * @err: gets what failed, with the state the volume was left in
 * @errlen: room in @err
 *
 * Return: REFS_UPG_EXIT_OK; REFS_UPG_EXIT_IO when a write, a flush or the
 * final check failed (@err names the state and that a second run finishes
 * it).
 */
int refs_upg_apply(struct refs_upg_run *r, const struct refs_upg_class *c,
		   char *err, size_t errlen)
{
	struct refs_strict_report sr;
	struct refs_upg_class after;
	char why[300] = "";
	size_t at;
	u32 i;
	int ret;

	r->lines_done = 0;
	r->strict_errors = 0;
	switch (c->state) {
	case REFS_UPG_SOURCE:
		ret = run_full(r, c->step, false, why, sizeof(why));
		break;
	case REFS_UPG_HALF_VBR:
		ret = 0;
		if (!c->ck[1 - c->newest].valid) {
			ret = repair_pair(r, c);
			if (ret)
				snprintf(why, sizeof(why),
					 "rewriting the torn checkpoint slot failed (%d)",
					 ret);
		}
		if (!ret)
			ret = run_full(r, c->step, true, why, sizeof(why));
		break;
	case REFS_UPG_HALF_CK:
		ret = run_twin(r, c, why, sizeof(why));
		break;
	case REFS_UPG_HALF_BAK:
		ret = run_backup(r, c, why, sizeof(why));
		break;
	case REFS_UPG_TARGET:
		r->state_after = REFS_UPG_TARGET;
		return REFS_UPG_EXIT_OK;
	default:
		snprintf(err, errlen, "%s; nothing was written", c->text);
		return REFS_UPG_EXIT_REFUSED;
	}
	if (refs_upg_classify(r->dev, c->step->to, &after)) {
		after.state = REFS_UPG_OTHER;
		after.why = REFS_UPG_WHY_NONE;
	}
	/*
	 * a finished Windows cut (HALF_BAK) is Windows' own result: native
	 * to the target, not a result of ours
	 */
	if (c->state == REFS_UPG_HALF_BAK && after.state == REFS_UPG_OTHER &&
	    after.why == REFS_UPG_WHY_NATIVE)
		after.state = REFS_UPG_TARGET;
	r->state_after = after.state;
	if (ret) {
		snprintf(err, errlen,
			 "%s; the volume is %s%s", why[0] ? why : "the write failed",
			 refs_upg_state_name(after.state),
			 after.state == REFS_UPG_SOURCE ? " (unchanged)" :
			 after.state == REFS_UPG_TARGET ? "" :
			 ": run refs-upgrade again to finish it");
		return REFS_UPG_EXIT_IO;
	}
	if (r->opts->stop_after || r->opts->no_check)
		return REFS_UPG_EXIT_OK;
	ret = refs_upg_final_check(r->dev, &sr);
	if (ret || sr.errors || after.state != REFS_UPG_TARGET) {
		r->strict_errors = sr.errors;
		at = snprintf(err, errlen,
			      "the volume was upgraded but fails the check (%s, %u errors)",
			      ret ? "the check did not run" :
			      refs_upg_state_name(after.state), sr.errors);
		for (i = 0; i < sr.n && at < errlen; i++)
			if (sr.f[i].sev == REFS_STRICT_ERR)
				at += snprintf(err + at, errlen - at, "\n  %s %s: %s",
					       sr.f[i].check, sr.f[i].fact,
					       sr.f[i].text);
		refs_strict_free(&sr);
		return REFS_UPG_EXIT_IO;
	}
	refs_strict_free(&sr);
	return REFS_UPG_EXIT_OK;
}
