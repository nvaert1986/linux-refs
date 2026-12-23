// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wsess.c - the writer session of one read-write mount, shared by
 * refs-fuse (spec 037 part B and D) and the kernel driver (spec 038): the
 * one open transaction, its commit, the poison path and the clean
 * dismount. Moved here from refs-fuse unchanged (038 T005).
 *
 * Choices of this file (the facts are the core's, specs 030 to 036):
 *  - one transaction is open at any time; the caller holds the mount's
 *    writer lock around every call here;
 *  - every checkpoint of the session carries no payload (F-WR-007,
 *    F-CKPT-048); the clean payload is written only by the dismount
 *    (F-WR-010, 036's payload), and never after a poisoning;
 *  - after each commit the volume, its namespace, the allocator and the
 *    transaction are opened again from the checkpoint just written (the
 *    reader has no view of the open transaction's dirty set); the next
 *    transaction begins with REFS_WTX_SESSION and the clock of that
 *    checkpoint, so only the session's own unclean checkpoint is
 *    accepted (030);
 *  - every commit flushes right after its checkpoint (030 commit with
 *    sync): the next allocator is read from disk, so freed clusters are
 *    reused only after the checkpoint that frees them is durable
 *    (F-WR-051, F-WR-021, FR-010); fsync needs nothing more;
 *  - the change journal (036) keeps its state in memory across commits:
 *    its records are written before each 030 commit, a failure there
 *    poisons the mount (its pages may be written already).
 */
#include "refs_wsess.h"
#include "refs_wrc.h"

/* Tables a delete or a rename touches besides directories (FR-015) */
static const unsigned int margin_roots[] = {
	REFS_ROOT_OBJECT, REFS_ROOT_OBJECT2, REFS_ROOT_PARENT_CHILD,
	REFS_ROOT_ALLOC_MEDIUM, REFS_ROOT_ALLOC_CONTAINER,
	REFS_ROOT_ALLOC_SMALL, 6,
};

static void cycle_close(struct refs_wsess *w)
{
	if (w->tx) {
		refs_wtx_release(w->tx);
		refs_free(w->tx);
		w->tx = NULL;
	}
	if (w->al) {
		refs_alloc_release(w->al);
		refs_free(w->al);
		w->al = NULL;
	}
}

/* Allocator, transaction and ID handle on the current volume */
static int cycle_open(struct refs_wsess *w, bool session)
{
	struct refs_wtx_opts opts = { .payload = REFS_WCKPT_PL_NONE };
	u64 denied;
	int ret;

	w->al = refs_zalloc(sizeof(*w->al));
	w->tx = refs_zalloc(sizeof(*w->tx));
	if (!w->al || !w->tx)
		return -ENOMEM;
	ret = refs_alloc_open(w->vol, NULL, w->al);
	/* deduplication's flagged clusters are never taken (spec 055 FR-008) */
	if (!ret)
		ret = refs_wrc_deny(w->vol, &w->al->deny, &denied);
	if (ret)
		return ret;
	refs_alloc_set_deny(w->al);
	refs_alloc_set_margin(w->al, w->margin);
	refs_alloc_walloc_ops(&w->ops);
	if (session) {
		opts.flags = REFS_WTX_SESSION;
		opts.session_clock = w->clock;
	}
	/* test tools only: a new log before the first commit's checkpoint */
	if (w->test_ctl && !w->committed) {
		opts.ctl = w->test_ctl;
		opts.ctl_ctx = w->test_ctl_ctx;
		opts.log_pos = w->test_log_pos;
	}
	ret = refs_wtx_begin(w->tx, &w->vol->pc, &w->vol->cmap, &w->vol->sb,
			     &w->ops, w->al, &opts);
	if (ret)
		return ret;
	return refs_wids_open(&w->ids, &w->vol->pc, &w->vol->cmap,
			      &w->vol->ck.roots[REFS_ROOT_OBJECT],
			      &w->vol->ck.roots[REFS_ROOT_OBJECT2]);
}

/*
 * The writer's margin (FR-015, proposal adopted 2026-12-06): the depths of
 * the global tables a delete touches as the volume has them now, and two
 * directory tables, each taken as one level deeper than the deepest of
 * those (a directory's depth is not known before it is opened: our own
 * bound, no on-disk value)
 */
static u64 margin_clusters(struct refs_wsess *w)
{
	u8 depth[ARRAY_SIZE(margin_roots) + 2];
	u32 n = 0, i;
	u8 deepest = 1;

	for (i = 0; i < ARRAY_SIZE(margin_roots); i++) {
		const struct refs_pageref *ref;
		struct refs_wtx_tbl tbl;
		struct refs_wnode node;

		if (refs_wtx_global_tbl(margin_roots[i], &tbl))
			continue;
		ref = refs_wtx_root(w->tx, margin_roots[i]);
		if (!ref || !ref->lcn[0])
			continue;
		if (refs_wtx_load(w->tx, &tbl, ref, true, &node))
			continue;
		depth[n] = node.level + 1;
		if (depth[n] > deepest)
			deepest = depth[n];
		n++;
		refs_wnode_release(&node);
	}
	depth[n++] = deepest + 1;
	depth[n++] = deepest + 1;
	return refs_wmargin_pages(depth, n) * w->vol->vbr.clusters_per_page;
}

/**
 * refs_wsess_start() - make a mount read-write
 * @w: zeroed state
 * @dev: the writable device
 * @oo: the reader's options (kept for the reopens)
 * @vol: the volume, through the mount gates already; owned from now on
 * @ns: its namespace; owned from now on
 * @commit_s: commit= seconds
 *
 * Writes nothing (FR-003): the transaction is begun, which only reads.
 *
 * Return: 0, or the refusal of the journal, the allocator or the begin.
 */
int refs_wsess_start(struct refs_wsess *w, struct refs_dev *dev,
		     const struct refs_open_opts *oo, struct refs_volume *vol,
		     struct refs_ns *ns, unsigned int commit_s)
{
	int ret;

	w->dev = dev;
	if (oo)
		w->oo = *oo;
	w->vol = vol;
	w->ns = ns;
	w->commit_s = commit_s;
	w->data_bound = REFS_WSESS_BOUND_DATA;
	refs_wpend_init(&w->pend);
	/* after a log replay the journal is the recreated one (FR-040) */
	ret = w->replay_clock ? refs_wusn_open_recreated(ns, &w->usn) :
				refs_wusn_open(ns, &w->usn);
	if (ret)
		return ret;
	/*
	 * after a log replay the newest checkpoint is the replay's discard
	 * checkpoint, without payload: the session takes it as its own
	 * (spec 041 FR-003, F-WR-062)
	 */
	w->clock = w->replay_clock;
	ret = cycle_open(w, w->replay_clock != 0);
	if (ret)
		return ret;
	/*
	 * spec 056 FR-012: a directory page that cannot be read leaves the
	 * mount writable only when the older checkpoint was walked whole;
	 * a page it reaches that fails makes the hold unknown, and then the
	 * read-write mount is refused instead of failing every change
	 */
	if (w->vol->pc.dmg && w->al->hold_unknown) {
		refs_log(REFS_LOG_ERR,
			 "read-write refused: a directory page cannot be read and the older checkpoint reaches it (the hold is unknown)");
		return -EROFS;
	}
	/*
	 * the replay's checkpoint is this session's: the clean unmount
	 * writes the payload even when nothing else changes (FR-037)
	 */
	w->committed = w->replay_clock != 0;
	w->margin = margin_clusters(w);
	refs_alloc_set_margin(w->al, w->margin);
	return 0;
}

/**
 * refs_wsess_ctx() - the namespace context of the next operation
 * @w: the writer
 * @c: filled; the caller adds is_open, usn_h and usn_open_delete
 */
void refs_wsess_ctx(struct refs_wsess *w, struct refs_wns_ctx *c)
{
	memset(c, 0, sizeof(*c));
	c->upcase = w->ns->upcase;
	c->pend = &w->pend;
	c->vol = w->vol;
	c->usn = w->usn;
}

/*
 * 3.1 to 3.3: pages stay in container 0 (refs_alloc_open(), F-WR-130
 * follow-up). With less room there than one delete of the margin may take
 * (a volume Windows itself filled further), every change is refused before
 * it starts instead of failing inside and stopping the writer for the
 * mount.
 */
static int wsess_cont0(const struct refs_wsess *w)
{
	u32 cpp;
	u64 need;

	if (!w->al || !w->al->meta_cont0 || !w->vol)
		return 0;
	cpp = w->vol->vbr.clusters_per_page;
	if (!cpp)
		return 0;
	need = w->margin / cpp / REFS_WMARGIN_OPS + 1;
	if (refs_alloc_meta_room(w->al, cpp, need) >= need)
		return 0;
	refs_log_ratelimited(REFS_LOG_WARN,
			     "refs: change refused (ENOSPC): no room for its pages; %s",
			     refs_alloc_qtext(REFS_AQ_META_CONT0));
	w->al->why = REFS_AQ_META_CONT0;
	return -ENOSPC;
}

/**
 * refs_wsess_check() - may an operation change the volume now
 * @w: the writer
 *
 * After a poisoning the mount is read-only (owner decision 2026-12-07,
 * 038 FR-006, as ext4's errors=remount-ro): later changes get -EROFS; the
 * change that failed got -EIO. On 3.1 to 3.3 a change also needs room
 * for its pages in container 0 (wsess_cont0()).
 *
 * Return: 0, -EROFS once the mount is poisoned or dismounted, -ENOSPC
 * without that room.
 */
int refs_wsess_check(const struct refs_wsess *w)
{
	if (w->poisoned || w->closed || !w->tx)
		return -EROFS;
	return refs_wgate_check(&w->gate) ?: wsess_cont0(w);
}

/* FR-009: drop the batch, stop writing, keep reading the last commit */
static int poison(struct refs_wsess *w, int err, const char *what)
{
	if (!err)
		err = -EIO;
	if (w->poisoned)
		return -EIO;
	refs_wgate_poison(&w->gate, w->tx, err);
	refs_wids_abort(&w->ids);
	if (w->usn)
		refs_wusn_release(w->usn);
	w->poisoned = true;
	w->changed = false;
	w->gen++;
	refs_log(REFS_LOG_ERR,
		 "%s failed (%d): writing stopped for this mount, the changes since the last commit are lost; reading goes on",
		 what, err);
	/*
	 * spec 056 FR-010: a thin Storage Spaces space fails a write outside
	 * its allocated slabs with ENOSPC at writeback or commit, never at
	 * the write call; the caller still gets -EIO (OQ-03 default)
	 */
	if (err == -ENOSPC)
		refs_log(REFS_LOG_ERR,
			 "no space for a write; if the device is a thin Storage Spaces space, a write outside its allocated slabs fails this way");
	return -EIO;
}

/**
 * refs_wsess_done() - account for an operation that called the core
 * @w: the writer
 * @ret: its result
 * @data: bytes of file data it wrote
 *
 * A refusal (the core checks before its first change, FR-007) leaves the
 * transaction as it was and is answered as it is; an error that failed
 * the transaction handle poisons the mount (FR-009).
 *
 * Return: 0, the refusal, or -EIO.
 */
int refs_wsess_done(struct refs_wsess *w, int ret, u64 data)
{
	if (!ret) {
		w->changed = true;
		w->data_bytes += data;
		return 0;
	}
	if (w->poisoned)	/* refused before it started: -EROFS */
		return ret;
	if (refs_wtx_state(w->tx) == REFS_WTX_FAILED)
		return poison(w, ret, "a change");
	return ret;
}

/*
 * Pages a change that adds data or names must find in the first metadata
 * container: the 64 pages the drivers allow one change (037 FR-015) plus
 * the margin's pages, which stay for deletes, renames and truncates. On
 * 3.1 to 3.3 container 0 is all the metadata room the volume has
 * (refs_alloc_open()), little for the whole margin on a small format:
 * there the pages of one delete of the margin stay (the room
 * wsess_cont0() asks of every change).
 */
#define WSESS_META_PAGES	64

static u64 wsess_meta_want(const struct refs_wsess *w)
{
	u32 cpp = w->vol->vbr.clusters_per_page;
	u64 keep = cpp ? w->margin / cpp : 0;

	if (w->al && w->al->meta_cont0)
		keep = keep / REFS_WMARGIN_OPS + 1;
	return WSESS_META_PAGES + keep + 1;
}

/*
 * The first metadata container holds less than twice what one more change
 * needs (refs_wsess_budget()) while the open transaction changed at least
 * half that many pages: the pages it replaced are held until its
 * checkpoint (F-WR-051), so it commits now and they come back, rather
 * than refusing names with ENOSPC or failing a rename inside (a
 * transaction of thousands of folders on a 3.7 volume did, spec 038). A
 * small transaction on a container that is nearly full anyway does not
 * commit (that only costs commits: a 3.7 64 KiB step run made 375). Our
 * own bound.
 */
static bool wsess_meta_low(const struct refs_wsess *w)
{
	u64 want;

	if (!w->al || !w->vol || !w->tx)
		return false;
	want = wsess_meta_want(w);
	if (w->tx->ndirty < want / 2)
		return false;
	want *= 2;
	return refs_alloc_meta_room(w->al, w->vol->vbr.clusters_per_page,
				    want) < want;
}

/**
 * refs_wsess_due() - is a commit due before the timer (FR-008 bounds)
 * @w: the writer
 *
 * Return: true when the dirty pages, the data or the journal's queue
 * passed its bound.
 */
bool refs_wsess_due(const struct refs_wsess *w)
{
	if (!w->changed || w->poisoned)
		return false;
	return w->tx->ndirty > REFS_WSESS_BOUND_PAGES ||
	       w->data_bytes >= w->data_bound ||
	       (w->usn && refs_wusn_want_commit(w->usn)) ||
	       wsess_meta_low(w);
}

/* The volume, the namespace and the next transaction after a commit */
static int reopen(struct refs_wsess *w)
{
	struct refs_dmg *dmg = w->vol->pc.dmg;
	int ret;

	cycle_close(w);
	refs_ns_close(w->ns);
	/* the directories the write gates found unreadable stay refused */
	w->vol->pc.dmg = NULL;
	refs_volume_close(w->vol);
	w->ns = NULL;
	w->vol = NULL;
	ret = refs_volume_open(w->dev, &w->oo, &w->vol);
	if (!ret) {
		w->vol->pc.dmg = dmg;
	} else if (dmg) {
		refs_free(dmg->ids);
		refs_free(dmg);
	}
	if (!ret)
		ret = refs_ns_open(w->vol, &w->ns);
	if (!ret)
		ret = cycle_open(w, true);
	return ret;
}

/**
 * refs_wsess_commit() - commit the open transaction (FR-008)
 * @w: the writer
 *
 * The journal's records, the roots every checkpoint carries (F-WR-022),
 * then 030's commit with the flush after the checkpoint (F-WR-040 rules 1
 * to 5); then the volume is opened again from it. Nothing to commit: 0.
 *
 * Return: 0, or -EIO (poisoned: the mount reads the last commit).
 */
int refs_wsess_commit(struct refs_wsess *w)
{
	const struct refs_ver_rules *vr;
	int ret = 0;

	if (w->poisoned || w->closed)
		return -EIO;
	if (!w->changed)
		return 0;
	if (w->usn && w->usn->queued) {
		struct refs_wusn_sink sink;
		struct refs_wusn_io io;
		u64 need = refs_wusn_written_need(w->usn);

		/*
		 * 3.1/3.2: the clusters the records reach become written in
		 * this transaction (F-WR-132 W-13)
		 */
		if (need > w->usn->written) {
			struct refs_wns_ctx c;

			refs_wsess_ctx(w, &c);
			ret = refs_wns_journal_written(w->tx, &c, need);
			if (ret)
				return poison(w, ret, "the journal's written clusters");
		}
		ret = refs_wusn_io_open(w->ns, w->dev, &io, &sink);
		io.j = w->usn;
		if (!ret)
			ret = refs_wusn_commit(w->usn, &sink);
		refs_wusn_io_close(&io);
		if (ret)
			return poison(w, ret, "the journal commit");
	}
	vr = refs_ver_rules(w->vol->vbr.minor);
	ret = refs_wtx_touch_required(w->tx, vr ? vr->roots : 0);
	if (!ret)
		ret = refs_wtx_commit(w->tx, true);
	if (ret)
		return poison(w, ret, "the commit");
	w->clock = refs_wtx_base(w->tx)->clock;
	if (w->usn && w->usn->unw)
		w->usn->written = refs_wusn_written_need(w->usn);
	refs_wids_commit(&w->ids);
	w->committed = true;
	w->changed = false;
	w->data_bytes = 0;
	w->commits++;
	w->gen++;
	ret = reopen(w);
	if (ret)
		return poison(w, ret, "the reopen after a commit");
	return 0;
}

/**
 * refs_wsess_close() - the clean unmount (FR-004)
 * @w: the writer
 *
 * The pending transaction commits, then both checkpoints get the clean
 * payload, each flushed (030 refs_wtx_dismount(), F-WR-010); with the
 * journal the payload is its state (036, F-CKPT-048), else four zeros. A
 * session that never committed writes nothing; a poisoned one writes no
 * clean checkpoint (it stays not clean, as after a crash).
 *
 * Return: 0, or the error (the volume then reads as not clean).
 */
int refs_wsess_close(struct refs_wsess *w)
{
	u64 p[4];
	int ret;

	if (w->closed)
		return 0;
	if (w->poisoned) {
		w->closed = true;
		return -EIO;
	}
	ret = refs_wsess_commit(w);
	if (!ret && w->committed) {
		if (w->usn)
			refs_wusn_payload(w->usn, p);
		ret = refs_wtx_dismount(w->tx, w->usn ? p : NULL);
		if (ret)
			refs_log(REFS_LOG_ERR,
				 "the clean dismount failed (%d): the volume reads as not clean",
				 ret);
	}
	w->closed = true;
	return ret;
}

/**
 * refs_wsess_free() - release everything
 * @w: the writer
 */
void refs_wsess_free(struct refs_wsess *w)
{
	cycle_close(w);
	refs_wpend_free(&w->pend);
	refs_wusn_close(w->usn);
	w->usn = NULL;
	refs_ns_close(w->ns);
	refs_volume_close(w->vol);
	w->ns = NULL;
	w->vol = NULL;
}

/**
 * refs_wsess_free_clusters() - free space for statfs (FR-015)
 * @w: the writer
 *
 * Return: the data containers' free clusters less held ones and the
 * margin (031 refs_alloc_free_avail()); 0 when poisoned.
 */
u64 refs_wsess_free_clusters(const struct refs_wsess *w)
{
	if (w->poisoned || !w->al)
		return 0;
	return refs_alloc_free_avail(w->al);
}

/**
 * refs_wsess_budget() - clusters pages and data may still take (031)
 * @w: the writer
 *
 * 0 also when the first metadata container cannot hold the pages of one
 * more change and the margin's (Windows' rule for the next one is not
 * known, Q-097 (1); 3.1 to 3.3: pages stay in container 0 above its floor,
 * refs_alloc_open()): the change is then refused with ENOSPC before it
 * begins, instead of failing inside it and poisoning the mount (found by
 * the soak runs: 858 folders in one folder on a 64 KiB volume). Logged
 * once per mount.
 *
 * Return: refs_alloc_budget() (free less Total Reserved, held clusters and
 * the margin); 0 when poisoned or as above.
 */
u64 refs_wsess_budget(struct refs_wsess *w)
{
	u32 cpp;
	u64 want;

	if (w->poisoned || !w->al || !w->vol)
		return 0;
	cpp = w->vol->vbr.clusters_per_page;
	want = wsess_meta_want(w);
	if (refs_alloc_meta_room(w->al, cpp, want) < want) {
		if (!w->meta_full && w->al->meta_cont0)
			refs_log(REFS_LOG_WARN,
				 "the format-time metadata container is full: new data and names are refused (ENOSPC), deletes go on; %s",
				 refs_alloc_qtext(REFS_AQ_META_CONT0));
		else if (!w->meta_full)
			refs_log(REFS_LOG_WARN,
				 "the first metadata container is full: new data and names are refused (ENOSPC), deletes go on; not supported yet: the next metadata container (Q-097 (1))");
		w->meta_full = true;
		return 0;
	}
	w->meta_full = false;
	return refs_alloc_budget(w->al);
}
