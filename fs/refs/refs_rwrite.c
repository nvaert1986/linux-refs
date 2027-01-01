// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_rwrite.c - the entry point of a log replay and its write sequence
 * (spec 041 FR-002, FR-004, FR-030 to FR-038, FR-040, FR-042, FR-043).
 *
 * refs_replay_prepare() is the one function the mount paths and the tools
 * call: it opens the volume, runs the analysis (refs_rplan.c), builds the
 * replay into an overlay (refs_rovl.c, refs_rapply.c) and checks the
 * replayed view with the reader. For R1 the overlay is handed back to be
 * read through; for a read-write mount the overlay is written to the
 * volume in Windows' order (refs_rwrite_run(), F-WR-062), the control
 * blocks of steps 2 and 5 with the fields of Windows' traces.
 */
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_replay.h"
#include "refs_util.h"
#include "refs_wckpt.h"
#include "refs_wgate.h"
#include "refs_wobj.h"
#include "refs_wusn.h"

static int set_why(struct refs_replay *out, enum refs_rwhy why, u64 detail,
		   const char *text)
{
	out->why = why;
	out->detail = detail;
	if (text && text[0])
		snprintf(out->msg, sizeof(out->msg), "%s", text);
	else
		snprintf(out->msg, sizeof(out->msg), "%s",
			 refs_rwhy_text(why));
	return -EROFS;
}

/**
 * refs_rwrite_step1() - the not-clean copy of step 1 (FR-031, F-WR-062)
 * @dev: the device (read)
 * @vol: the volume opened at its newest checkpoint
 * @out: one cluster: the newest checkpoint's content for the older slot,
 *	with the same clocks, allocator clock and log position, no payload,
 *	its own LCN and a new self checksum
 *
 * The newest checkpoint has a payload when it was marked clean with log
 * entries left (F-WR-142): the copy goes without it. After a cut both have
 * the same clock, and whichever is taken, the log is replayed again.
 *
 * Return: 0, -EINVAL when the volume needs no replay, or an error.
 */
int refs_rwrite_step1(struct refs_dev *dev, const struct refs_volume *vol,
		      u8 *out)
{
	const struct refs_vbr *v = &vol->vbr;
	u64 target = vol->sb.ckpt_lcn[1 - vol->ck.copy];
	u32 ref_off;
	int type, ret;

	if (!vol->ck.unclean)
		return -EINVAL;
	type = refs_wr_self_csum_type(v->cluster_size);
	if (type < 0)
		return type;
	ret = refs_read_cluster(dev, v, vol->ck.lcn, out);
	if (ret)
		return ret;
	if (vol->ck.pl_len) {
		if (!refs_in_bounds(v->cluster_size, vol->ck.pl_off,
				    vol->ck.pl_len))
			return -REFS_EFSCORRUPTED;
		memset(out + vol->ck.pl_off, 0, vol->ck.pl_len);
	}
	refs_put_le32(out + REFS_CKPT_PAYLOAD_OFF, 0);
	refs_put_le32(out + REFS_CKPT_PAYLOAD_LEN, 0);
	refs_put_le64(out + REFS_HDR_SELF_LCN_OFF, target);
	ref_off = refs_le32(out + REFS_CKPT_SELF_REF_OFF);
	return refs_self_csum_seal(out, v->cluster_size, ref_off,
				   vol->ck.ref_size, target, type);
}

/* One control block, written whole and flushed (FR-032) */
static int ctl_put(struct refs_dev *dev, const struct refs_rplan *p, u64 seq,
		   u64 start, u64 end, u32 gen, u32 w44, u32 cs)
{
	u8 *blk = refs_alloc(REFS_MLOG_BLOCK);
	int idx = seq & 1 ? 0 : 1;
	int ret;

	if (!blk)
		return -ENOMEM;
	ret = refs_mlog_ctl_next(&p->log, seq, start, end, gen, w44, blk);
	if (!ret)
		ret = refs_dev_write(dev, p->log.ctl_lcn[idx] * cs, blk,
				     REFS_MLOG_BLOCK);
	if (!ret)
		ret = refs_dev_flush(dev);
	refs_free(blk);
	return ret;
}

/*
 * The control blocks of a replay (F-WR-062 steps 2 and 5, V on the three
 * traces): each write takes the next sequence number, odd ones to the
 * first block, even ones to the second (F-LOG-009). Step 2 writes both:
 * log start unchanged, +0x20 the end the scan found, generation + 1, flags
 * 0x1, +0x40 1, +0x44 as found. Step 5 writes the one control write that
 * precedes Windows' next checkpoint: +0x18 = +0x20 = the discard position,
 * the generation of step 2, +0x44 the clock of the newest checkpoint, the
 * discard checkpoint's. A cut after the discard checkpoint and before or
 * after this write leaves a volume Windows accepts with the full replay
 * (F-WR-062 "A cut right after the discard checkpoint").
 */
static int ctl_std(void *ctx, struct refs_dev *dev, const struct refs_rplan *p,
		   int step, u64 clock)
{
	const struct refs_mlog *log = &p->log;
	u32 cs = p->cluster_size;
	u64 seq = log->seq[0] > log->seq[1] ? log->seq[0] : log->seq[1];
	u32 gen = log->generation + (p->complete ? 0 : 1);
	int i, ret = 0;

	if (!cs || !gen)
		return -EINVAL;
	if (step == 2) {
		for (i = 1; i <= 2 && !ret; i++)
			ret = ctl_put(dev, p, seq + i, log->start_lsn,
				      p->win.end_lsn, gen,
				      refs_mlog_ctl_w44(log, (seq + i) & 1 ?
							0 : 1), cs);
		return ret;
	}
	/* a replay completed by an earlier mount: its generation stays */
	if (step == 5)
		return ctl_put(dev, p, seq + (p->complete ? 1 : 3), p->discard,
			       p->discard, gen, (u32)clock, cs);
	return -EINVAL;
}

const struct refs_rwrite_ctl refs_rwrite_ctl_std = { ctl_std, NULL };

struct step3 {
	struct refs_dev *dev;
	u64 skip_from;
	u64 skip_to;
};

static int step3_blk(void *ctx, u64 off, const u8 *data)
{
	struct step3 *s = ctx;

	if (off >= s->skip_from && off < s->skip_to)
		return 0;
	return refs_dev_write(s->dev, off, data, 4096);
}

struct step4 {
	struct refs_dev *dev;
	u64 from;
	u64 to;
	u32 n;
};

static int step4_blk(void *ctx, u64 off, const u8 *data)
{
	struct step4 *s = ctx;
	int ret;

	if (off < s->from || off >= s->to)
		return 0;
	ret = refs_dev_write(s->dev, off, data, 4096);
	if (!ret)
		s->n++;
	return ret;
}

/**
 * refs_rwrite_run() - write a replay to the volume (FR-031 to FR-035)
 * @dev: the volume's device, writable
 * @ovl: the overlay the replay committed into
 * @p: the plan (log, discard position)
 * @vol: the volume as opened before the replay (newest checkpoint)
 * @ctl: the control block writer of steps 2 and 5; NULL for
 *	refs_rwrite_ctl_std
 *
 * The order of F-WR-062, each step behind a flush: 1 the not-clean copy
 * into the older slot; 2 the control blocks; 3 every overlay block but
 * the discard checkpoint; 4 the discard checkpoint into the newest slot;
 * 5 the control blocks at the discard position. A cut before step 4
 * leaves the old position in both slots and the log unchanged, so the
 * next mount replays again (FR-036).
 *
 * Return: 0, or the device error (before step 4: the volume is as at a cut
 * before the discard, and the next mount replays again).
 */
int refs_rwrite_run(struct refs_dev *dev, struct refs_dev *ovl,
		    const struct refs_rplan *p, const struct refs_volume *vol,
		    const struct refs_rwrite_ctl *ctl)
{
	const struct refs_vbr *v = &vol->vbr;
	struct step3 s3 = { .dev = dev };
	struct step4 s4 = { .dev = dev };
	u64 newest = vol->ck.lcn;
	u64 clock = vol->ck.clock + 1;
	u8 *buf;
	int ret;

	if (!ctl)
		ctl = &refs_rwrite_ctl_std;
	if (!ctl->write)
		return -EINVAL;
	if (!dev->writable || p->why != REFS_RWHY_OK)
		return -EINVAL;
	buf = refs_alloc(v->cluster_size);
	if (!buf)
		return -ENOMEM;
	/* 1: both slots name the old position */
	ret = refs_rwrite_step1(dev, vol, buf);
	if (!ret)
		ret = refs_dev_write_clusters(dev, v,
					      vol->sb.ckpt_lcn[1 - vol->ck.copy],
					      buf, 1);
	refs_free(buf);
	if (!ret)
		ret = refs_dev_flush(dev);
	/* 2: the control blocks, generation + 1 */
	if (!ret)
		ret = ctl->write(ctl->ctx, dev, p, 2, clock);
	/* 3: the replayed pages */
	s3.skip_from = newest * v->cluster_size;
	s3.skip_to = s3.skip_from + v->cluster_size;
	if (!ret)
		ret = refs_rovl_each(ovl, step3_blk, &s3);
	if (!ret)
		ret = refs_dev_flush(dev);
	/* 4: the discard checkpoint into the slot that held the newest */
	s4.from = s3.skip_from;
	s4.to = s3.skip_to;
	if (!ret)
		ret = refs_rovl_each(ovl, step4_blk, &s4);
	if (!ret && s4.n * 4096ULL != v->cluster_size)
		ret = -EIO;
	if (!ret)
		ret = refs_dev_flush(dev);
	/* 5: the control block at the discard position */
	if (!ret)
		ret = ctl->write(ctl->ctx, dev, p, 5, clock);
	return ret;
}

/*
 * FR-040: a volume whose change journal is on: object 0x520 holds the
 * "Change Journal" row (F-USN-001), whatever the checkpoint's payload
 */
static int journal_on(struct refs_volume *vol, bool *on)
{
	static const char cj[] = "Change Journal";
	u8 uname[2 * (sizeof(cj) - 1)], *nb;
	struct refs_entry e;
	struct refs_ns *ns;
	u32 i;
	int ret;

	*on = false;
	for (i = 0; i < sizeof(cj) - 1; i++) {
		uname[2 * i] = (u8)cj[i];
		uname[2 * i + 1] = 0;
	}
	nb = refs_zalloc(2 * REFS_NS_NAME_MAX);
	if (!nb)
		return -ENOMEM;
	ret = refs_ns_open(vol, &ns);
	if (!ret) {
		ret = refs_ns_lookup(ns, REFS_WFMT_SYSDIR, uname, sizeof(cj) - 1,
				     &e, nb);
		if (!ret)
			*on = !e.is_dir;
		else if (ret == -ENOENT)
			ret = 0;
		refs_ns_close(ns);
	}
	refs_free(nb);
	return ret;
}

/**
 * refs_replay_journal() - the journal of a read-write replay (FR-040)
 * @dev: the device the replay wrote
 * @oo: the reader's options, or NULL
 * @r: the replay's result with @r->journal set; @r->clock becomes the
 *	clock of the checkpoint this writes
 * @now: the time as a FILETIME: the new journal ID (F-WR-047 (3): the
 *	guest's time at the replay mount)
 *
 * After the discard checkpoint, as Windows: the journal gets a new ID, the
 * rest stays (refs_rapply_journal()); the writer session then opens it as
 * recreated (refs_wusn_open_recreated()). A failure leaves the replayed
 * volume with its old journal: the next mount recreates it.
 *
 * Return: 0, or an error.
 */
int refs_replay_journal(struct refs_dev *dev, const struct refs_open_opts *oo,
			struct refs_replay *r, u64 now)
{
	struct refs_open_opts o = {};
	struct refs_volume *vol;
	struct refs_ns *ns;
	int ret;

	if (!r->journal)
		return 0;
	if (oo)
		o = *oo;
	ret = refs_volume_open(dev, &o, &vol);
	if (ret)
		return ret;
	if (vol->ck.clock != r->clock) {
		refs_volume_close(vol);
		return -EINVAL;
	}
	ret = refs_ns_open(vol, &ns);
	if (!ret) {
		ret = refs_rapply_journal(vol, ns->upcase, r->clock, now);
		refs_ns_close(ns);
	}
	refs_volume_close(vol);
	if (!ret)
		r->clock++;
	return ret;
}

/* Build the replay into @ovl and check the replayed view (FR-002, FR-004) */
static int build(struct refs_dev *ovl, const struct refs_open_opts *oo,
		 struct refs_rplan *p, const struct refs_volume *vol0,
		 enum refs_replay_mode mode, struct refs_replay *out)
{
	struct refs_volume *vol;
	struct refs_ns *ns;
	char msg[REFS_WGATE_MSG_LEN];
	int ret;

	ret = refs_volume_open(ovl, oo, &vol);
	if (ret)
		return ret;
	ret = refs_ns_open(vol, &ns);
	if (!ret) {
		ret = refs_rapply_run(vol, p, ns->upcase);
		refs_ns_close(ns);
	}
	refs_volume_close(vol);
	if (ret == -EROFS)
		return set_why(out, p->why, p->detail, p->text);
	if (ret)
		return ret;
	/* the reader opens the replayed view at the discard checkpoint */
	ret = refs_volume_open(ovl, oo, &vol);
	if (ret)
		return set_why(out, REFS_RWHY_RECHECK, (u64)-ret, NULL);
	if (vol->ck.clock != vol0->ck.clock + 1 ||
	    vol->ck.log_lsn != p->discard || vol->ck.lcn != vol0->ck.lcn) {
		refs_volume_close(vol);
		return set_why(out, REFS_RWHY_RECHECK, vol->ck.clock, NULL);
	}
	/* a read-write mount: the allow-list on the replayed state (FR-002) */
	if (mode == REFS_REPLAY_WRITE) {
		ret = refs_wgate_volume(vol, msg, sizeof(msg));
		/*
		 * spec 056 FR-012: a replay over a directory page that cannot
		 * be read is refused (fail closed); the volume is not written
		 */
		if (!ret && vol->pc.dmg) {
			snprintf(msg, sizeof(msg),
				 "a directory page cannot be read");
			ret = -EROFS;
		}
		if (!ret)
			ret = refs_wallow_volume(vol, msg, sizeof(msg));
		if (ret) {
			refs_volume_close(vol);
			return set_why(out, REFS_RWHY_RECHECK, 0, msg);
		}
	}
	refs_volume_close(vol);
	return 0;
}

static void stats(struct refs_replay *out, const struct refs_rplan *p,
		  const struct refs_volume *vol)
{
	if (p->win.n) {
		out->first_lsn = p->win.lsn[0];
		out->last_lsn = p->win.lsn[p->win.n - 1];
	}
	out->entries = p->win.n;
	out->applied = p->applied;
	out->skipped = p->skipped;
	out->dropped = p->win.dropped;
	if (p->win.end == REFS_MLOG_END_CSUM)
		out->bad_lsn = p->win.end_lsn;
	out->clock = vol->ck.clock + 1;
	out->discard = p->discard;
}

/**
 * refs_replay_prepare() - replay a volume's log (spec 041; the one entry
 *	point of the mount paths and the tools)
 * @dev: the volume's device
 * @oo: the reader's options (older_ckpt must be off), or NULL
 * @mode: REFS_REPLAY_MEMORY (R1) or REFS_REPLAY_WRITE (read-write mount)
 * @flags: REFS_REPLAY_UNVERIFIED (unverified=replay); REFS_REPLAY_OWN_BASE
 *	(R1: the returned overlay owns @dev, also released with it)
 * @out: the result; @out->dev is NULL when the volume needs no replay
 *
 * FR-001: a volume whose newest checkpoint has the clean payload needs no
 * replay: 0 with @out->dev NULL and nothing read of the log. Otherwise the
 * analysis, the replay into an overlay and the check of the replayed view
 * run; R1 returns the overlay in @out->dev, frozen (open the volume on it;
 * it selects the discard checkpoint). A read-write mount writes the
 * replay to @dev in Windows' order (refs_rwrite_run()) and returns 0 with
 * @out->clock, the discard checkpoint's clock: the caller opens the volume
 * again from @dev and starts its writer session with that clock (FR-003).
 * A volume whose change journal is on gets @out->journal: the caller
 * recreates the journal with refs_replay_journal() before it reopens.
 *
 * Return: 0; -EROFS with @out->why and @out->msg set (FR-043); -EINVAL for
 * @oo with older_ckpt; or the reader's error.
 */
int refs_replay_prepare(struct refs_dev *dev, const struct refs_open_opts *oo,
			enum refs_replay_mode mode, unsigned int flags,
			struct refs_replay *out)
{
	struct refs_open_opts o = {};
	struct refs_volume *vol;
	struct refs_rplan *p;
	struct refs_dev *ovl = NULL;
	bool jon = false;
	int ret;

	memset(out, 0, sizeof(*out));
	if (oo)
		o = *oo;
	if (o.older_ckpt)
		return -EINVAL;
	ret = refs_volume_open(dev, &o, &vol);
	if (ret)
		return ret;
	if (!refs_replay_needed(vol)) {
		refs_volume_close(vol);
		return 0;
	}
	p = refs_zalloc(sizeof(*p));
	if (!p) {
		refs_volume_close(vol);
		return -ENOMEM;
	}
	ret = refs_rplan_build(vol, flags, p);
	if (ret)
		goto out;
	stats(out, p, vol);
	if (p->why != REFS_RWHY_OK) {
		ret = set_why(out, p->why, p->detail, p->text);
		goto out;
	}
	/*
	 * 3.1 to 3.3: F-LOG-019's seventh pass replayed volumes with the
	 * change journal off only (W-9); one that has it on is refused
	 */
	if (vol->vbr.minor < 4) {
		ret = journal_on(vol, &jon);
		if (ret)
			goto out;
		if (jon) {
			ret = set_why(out, REFS_RWHY_JOURNAL, 0, NULL);
			goto out;
		}
	}
	if (p->complete) {
		/*
		 * the replay is in the newest checkpoint already: R1 reads
		 * the device; a read-write mount writes the control block
		 * the cut replay did not write and takes that checkpoint
		 */
		out->complete = true;
		out->clock = vol->ck.clock;
		if (mode == REFS_REPLAY_WRITE) {
			ret = journal_on(vol, &jon);
			if (ret)
				goto out;
			out->journal = jon;
			ret = dev->writable ? refs_rwrite_ctl_std.write(NULL,
				dev, p, 5, vol->ck.clock) : -EINVAL;
			if (ret)
				set_why(out, REFS_RWHY_WRITE, (u64)-ret, NULL);
		}
		goto out;
	}
	if (mode == REFS_REPLAY_WRITE) {
		ret = journal_on(vol, &jon);
		if (ret)
			goto out;
		out->journal = jon;
	}
	ret = refs_rovl_create(dev, false, REFS_REPLAY_MAX_BYTES, &ovl);
	if (ret)
		goto out;
	p->memory = mode == REFS_REPLAY_MEMORY;
	ret = build(ovl, &o, p, vol, mode, out);
	if (ret)
		goto out;
	stats(out, p, vol);
	if (mode == REFS_REPLAY_WRITE) {
		/* G-11: no control block writer ships; nothing is written */
		ret = refs_rwrite_run(dev, ovl, p, vol, NULL);
		if (ret == -EROFS)
			set_why(out, REFS_RWHY_WRITE, 0, NULL);
		goto out;
	}
	refs_rovl_freeze(ovl);
	if (flags & REFS_REPLAY_OWN_BASE)
		refs_rovl_own_base(ovl);
	out->dev = ovl;
	ovl = NULL;
out:
	if (ovl)
		refs_dev_put(ovl);
	refs_rplan_free(p);
	refs_free(p);
	refs_volume_close(vol);
	return ret;
}

/**
 * refs_replay_log() - the log lines of a replay (FR-013, FR-042, FR-043)
 * @r: the result of refs_replay_prepare()
 */
void refs_replay_log(const struct refs_replay *r)
{
	if (r->why != REFS_RWHY_OK) {
		refs_log(REFS_LOG_ERR, "log replay refused: %s", r->msg);
		return;
	}
	refs_log(REFS_LOG_INFO,
		 "log replay: window 0x%llx to 0x%llx, %u entries, %u transactions applied, %u skipped",
		 (unsigned long long)r->first_lsn,
		 (unsigned long long)r->last_lsn, r->entries, r->applied,
		 r->skipped);
	if (r->dropped)
		refs_log(REFS_LOG_WARN,
			 "log replay: the entry at LSN 0x%llx is damaged; %u later entries are ignored, as Windows does",
			 (unsigned long long)r->bad_lsn, r->dropped);
}
