// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_strict.c - the strict checker (spec 029 FR-009, plan part A).
 *
 * Windows mounts a volume with wrong record sizes, a wrong link count, a
 * stale second object table copy or a page clock above the checkpoint,
 * and says nothing (F-WR-015); the only check it really makes is the
 * mount (F-WR-014). These checks find what Windows lets through, on the
 * versions a 2.0 writer writes (3.4, 3.7, 3.14). Each finding names the
 * check of the plan (S1 to S17) and the fact it rests on.
 *
 * Not yet: the exact allocation (S8) and the 3.4 container counters (S9)
 * wait for the fixed set and the other cluster holders (RE track,
 * 2026-11-27); file numbers against the directory counters (S13) wait
 * for the object row payload offsets. They are reported as not checked.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc_load.h"
#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_page.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "refs_upgrade.h"
#include "refs_util.h"
#include "refs_wsd.h"

/* Allocator rows (F-WR-016) */
#define ALLOC_FREE		0x10
#define ALLOC_KIND		0x12
#define ALLOC_BMOFF		0x14
#define ALLOC_BITMAP		0x18
#define ALLOC_KIND_BITMAP	1
#define ALLOC_KIND_EMPTY5	5	/* H: a bitmap row with no bit set */
#define ALLOC_KIND_EMPTY9	9	/* H: the same, 3.14 */
#define ALLOC_KIND_WHOLE	2	/* no bitmap: the range in one state */
/*
 * 3.1-made volumes (boot sector flags 0x0A, F-WR-067): table 0x21 rows of
 * flags 0x6, no bitmap, all free, reserved (F-WR-125 Q-110 (3); meaning
 * from the bits, H)
 */
#define ALLOC_KIND_RESV6	6
#define VBR_FROM31		0x0A
#define ALLOC_FREE_MAX		0xFFFF

/* The table-specific area of a root page's index root (F-BTREE-025) */
#define IROOT_OFF		0x50	/* F-BTREE-014 */
#define IROOT_AREA		0x28
#define SUM_TOTAL		0x08	/* F-WR-018 */
#define SUM_FREE		0x10

/* Page header clock (F-BTREE-005) */
#define PAGE_CLOCK		0x10

/* Upgrade pending (F-VBR-031, F-WR-012) */
#define VBR_FLAG_UPGRADE	0x80

#define MAX_DIRS		0x400000	/* 4 Mi directories */

/* The system directory (F-WR-025: 0x600 -> 0x520) */
#define REFS_DIR_SYSTEM		0x520

struct file_ent {
	u64 dir;
	u64 num;
	u32 names;
	u32 links;
	bool used;
	bool unnamed;	/* its sub-type 1 name has no named 0x20 row */
};

/* A 0x20 row of the name form: the file number a name has in its directory */
struct idrow {
	u64 num;
	u32 off;		/* the name in struct strict.idnames */
	u16 len;
};

/* An allocator row, kept for the exact allocation check (S8) */
struct arow {
	u64 table;
	u64 start;
	u64 len;
	bool bitmap;		/* a bitmap row (F-WR-016) */
	bool used;		/* no bitmap, free 0: the whole range in use */
	const u8 *bm;		/* the bitmap (a copy), @len bits */
};

/* A directory's file number counter, from its object row (F-WR-026) */
struct dcount {
	u64 dir;
	u64 counter;
};

struct strict {
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct refs_strict_report *r;
	u8 *owned;		/* one bit per cluster: a page, extent or fixed part */
	u64 nclusters;
	bool s8_off;		/* something S8 cannot account for: skipped */
	bool upg_half;		/* a half-done refs-upgrade (S-UPG) */
	const char *s8_why;
	struct arow *rows;
	u32 nrows;
	u32 rcap;
	struct dcount *dc;	/* directories' file number counters (S13) */
	u32 ndc;
	u32 dccap;
	struct file_ent *files;
	u64 nfiles;
	u64 cap;
	u64 *dirs;
	u64 ndirs;
	u64 dcap;
	u64 clock_over;
	u64 clock_first;
	u64 clock_max;
	struct idrow *ids;	/* the current directory's 0x20 rows (F-NS-036) */
	u32 nids;
	u32 idcap;
	u8 *idnames;
	u32 idnlen;
	u32 idncap;
	u64 own_work;		/* clusters marked so far, against OWN_BUDGET */
	bool own_over;
	u64 entries;		/* entries listed by check_names, against NAMES_BUDGET */
};

/*
 * Work budgets against hostile volumes: marking clusters costs at most a
 * few passes over the volume (extent rows may overlap, but not without
 * end), and listing directories at most a fixed number of entries; past
 * either the check stops with an S1 error instead of running for hours
 */
#define OWN_BUDGET(n)		(8 * (n) + (1ULL << 24))
#define NAMES_BUDGET		(64ULL << 20)

static void add(struct refs_strict_report *r, enum refs_strict_sev sev,
		const char *check, const char *fact, const char *fmt, ...)
{
	struct refs_strict_finding *f;
	bool lag;
	va_list ap;

	/*
	 * Without the clean payload the checkpoint's trees need the redo
	 * log to be complete: Windows' own power-cut captures have record
	 * sizes and allocations behind the data (EXP-170, F-WR-021). What
	 * the log may complete is a warning there; damage (S1), the
	 * payload (S10) and the log position (S11) stay errors.
	 */
	lag = !strcmp(check, "S2") || !strcmp(check, "S4") ||
	      !strcmp(check, "S5") || !strcmp(check, "S6") ||
	      !strcmp(check, "S7") || !strcmp(check, "S13");
	if (sev == REFS_STRICT_ERR && !r->clean && lag)
		sev = REFS_STRICT_WARN;
	if (sev == REFS_STRICT_ERR)
		r->errors++;
	else if (sev == REFS_STRICT_WARN)
		r->warnings++;
	if (r->n == r->cap) {
		u32 cap = r->cap ? 2 * r->cap : 64;
		void *p = realloc(r->f, cap * sizeof(*r->f));

		if (!p)
			return;		/* counted, not listed */
		r->f = p;
		r->cap = cap;
	}
	f = &r->f[r->n++];
	f->sev = sev;
	f->check = check;
	f->fact = fact;
	va_start(ap, fmt);
	vsnprintf(f->text, sizeof(f->text), fmt, ap);
	va_end(ap);
}

static void s8_skip(struct strict *st, const char *why);

/* Mark [@lcn, @lcn + @n): the partial bytes bit by bit, the rest bytewise */
static void own(struct strict *st, u64 lcn, u64 n)
{
	u64 i = lcn, end = lcn + n;

	if (!st->owned || st->own_over)
		return;
	if (lcn >= st->nclusters || n > st->nclusters - lcn) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-WR-035",
		    "clusters 0x%llx+0x%llx lie outside the volume",
		    (unsigned long long)lcn, (unsigned long long)n);
		return;
	}
	st->own_work += n;
	if (st->own_work > OWN_BUDGET(st->nclusters)) {
		st->own_over = true;
		add(st->r, REFS_STRICT_ERR, "S1", "F-WR-035",
		    "pages and extents name more than %llu clusters in all (overlapping without end): the cluster accounting stops",
		    (unsigned long long)OWN_BUDGET(st->nclusters));
		s8_skip(st, "the cluster accounting stopped (work budget)");
		return;
	}
	for (; i < end && i % 8; i++)
		st->owned[i / 8] |= 1 << (i % 8);
	if (end - i >= 8) {
		memset(st->owned + i / 8, 0xFF, (end - i) / 8);
		i += (end - i) / 8 * 8;
	}
	for (; i < end; i++)
		st->owned[i / 8] |= 1 << (i % 8);
}

static bool bit(const u8 *b, u64 i)
{
	return b[i / 8] & (1 << (i % 8));
}

static void s8_skip(struct strict *st, const char *why)
{
	if (!st->s8_off) {
		st->s8_off = true;
		st->s8_why = why;
	}
}

/**
 * refs_strict_supported() - whether the strict checks know this version
 * @vol: the volume
 *
 * Return: true on ReFS 3.4, 3.7 and 3.14 (the 2.0 versions, plan-2.x);
 * the others follow with the writer (2.5).
 */
bool refs_strict_supported(const struct refs_volume *vol)
{
	if (vol->vbr.v1x || vol->vbr.major != REFS_MAJOR)
		return false;
	return vol->vbr.minor == 4 || vol->vbr.minor == 7 ||
	       vol->vbr.minor == 14;
}

/* S3: every page read, its clock against the checkpoint's (F-BTREE-005) */
static void page_seen(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct strict *st = ctx;
	u64 clock;
	u32 i;

	st->r->pages++;
	for (i = 0; i < nlcns; i++)
		own(st, lcns[i], 1);
	if (pg->borrowed || pg->size < PAGE_CLOCK + 8)
		return;
	clock = refs_le64(pg->data + PAGE_CLOCK);
	if (clock > st->vol->ck.clock) {
		if (!st->clock_over++)
			st->clock_first = lcns[0];
		if (clock > st->clock_max)
			st->clock_max = clock;
	}
}

/* S10, S12: the checkpoint payload and the VBR (F-WR-006, F-WR-012) */
static void check_ckpt(struct strict *st)
{
	const struct refs_ckpt *ck = &st->vol->ck;

	st->r->clean = ck->pl_len != 0;
	if (!ck->pl_len && ck->pl_off)
		add(st->r, REFS_STRICT_ERR, "S10", "F-WR-006",
		    "checkpoint payload offset 0x%x with length 0 (no payload is offset 0 and length 0)",
		    ck->pl_off);
	if (st->vol->vbr.flags & VBR_FLAG_UPGRADE)
		add(st->r, REFS_STRICT_INFO, "S12", "F-WR-012",
		    "VBR flag 0x80: an upgrade is pending; a writer must not write");
}

/*
 * S-UPG: a half-done refs-upgrade (spec 043 FR-022, T037): the VBR names the
 * target while a checkpoint is still of the source's version and form. The
 * two states a run of ours leaves between its lines are one warning; any
 * other checkpoint of a version other than the VBR's is an error
 * (F-CKPT-005). Only looked into when the two copies differ.
 */
static void check_upgrade(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	struct refs_upg_class c;
	u8 minor = vol->vbr.minor;
	u8 *buf;
	bool same;

	if (minor != 7 && minor != 14)
		return;
	buf = malloc(vol->vbr.cluster_size);
	if (!buf)
		return;
	same = !refs_read_cluster(vol->dev, &vol->vbr,
				  vol->sb.ckpt_lcn[1 - vol->ck.copy], buf) &&
	       refs_le16(buf + REFS_CKPT_MINOR_OFF) == vol->ck.minor &&
	       refs_le32(buf + REFS_CKPT_REF_SIZE_OFF) == vol->ck.ref_size;
	free(buf);
	if (same && vol->ck.minor == minor)
		return;
	if (refs_upg_classify(vol->dev, minor, &c))
		return;
	if (c.state == REFS_UPG_HALF_VBR || c.state == REFS_UPG_HALF_CK)
		st->upg_half = true;
	if (st->upg_half)
		add(st->r, REFS_STRICT_WARN, "S-UPG", "F-CKPT-005",
		    "half-done refs-upgrade from 3.%u to 3.%u: run refs-upgrade --to 3.%u again",
		    c.step->from, c.step->to, c.step->to);
	else if (c.state != REFS_UPG_TARGET && vol->ck.minor != minor)
		add(st->r, REFS_STRICT_ERR, "S-UPG", "F-CKPT-005",
		    "checkpoint of version 3.%u under a 3.%u VBR: %s",
		    vol->ck.minor, minor, c.text);
}

/* S11: entries the checkpoint's position would replay (F-WR-036) */
struct after_walk {
	u64 records;
	u64 first;
	u64 max;
};

static int after_rec(void *ctx, const struct refs_log_rec *rec)
{
	struct after_walk *w = ctx;

	if (rec->lsn > w->max)
		w->max = rec->lsn;
	if (rec->after && !w->records++)
		w->first = rec->lsn;
	return 0;
}

/*
 * S11, S14: the log position (F-WR-003). Position 0 is refused by 3.4/3.7
 * and resets the log on 3.14, in any state. On a clean volume the position
 * equals both LSNs of the control area (F-WR-009, F-WR-036), and the log
 * (the entries with the control area's GUID) has nothing after it.
 */
static void check_log(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	u64 pos = vol->ck.log_lsn;
	struct after_walk w = {};
	struct refs_log_info li;
	int ret;

	if (!pos) {
		add(st->r, REFS_STRICT_ERR, "S11", "F-WR-003",
		    "checkpoint log position 0");
		return;
	}
	/* while mounted the LSNs move ahead: compare clean volumes only */
	if (!st->r->clean)
		return;
	ret = refs_log_find(vol, &li);
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S11", "F-LOG-001",
		    "log not found (%d)", ret);
		return;
	}
	if (!li.have_ctl) {
		add(st->r, REFS_STRICT_ERR, "S11", "F-WR-036",
		    "log control area unreadable");
	} else if ((pos < li.ctl_lsn[0] || pos < li.ctl_lsn[1]) &&
		   st->upg_half) {
		/*
		 * refs-upgrade writes the new log after the VBR and before the
		 * checkpoints that name it (F-WR-126 "Order"): the S-UPG state
		 */
		add(st->r, REFS_STRICT_WARN, "S11", "F-WR-126",
		    "checkpoint log position 0x%llx below the new log's 0x%llx/0x%llx of a half-done refs-upgrade",
		    (unsigned long long)pos,
		    (unsigned long long)li.ctl_lsn[0],
		    (unsigned long long)li.ctl_lsn[1]);
		return;
	} else if (pos < li.ctl_lsn[0] || pos < li.ctl_lsn[1]) {
		add(st->r, REFS_STRICT_ERR, "S11", "F-WR-003",
		    "checkpoint log position 0x%llx below the log control area's 0x%llx/0x%llx (Server 2019/2022 refuse the mount)",
		    (unsigned long long)pos,
		    (unsigned long long)li.ctl_lsn[0],
		    (unsigned long long)li.ctl_lsn[1]);
		return;
	} else if (pos > li.ctl_lsn[0] || pos > li.ctl_lsn[1]) {
		add(st->r, REFS_STRICT_WARN, "S14", "F-WR-003",
		    "checkpoint log position 0x%llx past the log control area's 0x%llx/0x%llx (accepted; Windows never writes it)",
		    (unsigned long long)pos,
		    (unsigned long long)li.ctl_lsn[0],
		    (unsigned long long)li.ctl_lsn[1]);
	}
	ret = refs_log_walk(vol, &li, true, after_rec, &w);
	if (ret)
		add(st->r, REFS_STRICT_ERR, "S11", "F-LOG-001",
		    "log not readable (%d)", ret);
	else if (w.records)
		add(st->r, REFS_STRICT_ERR, "S11", "F-WR-036",
		    "checkpoint log position 0x%llx: %llu log records after it would be replayed (first at LSN 0x%llx)",
		    (unsigned long long)pos, (unsigned long long)w.records,
		    (unsigned long long)w.first);
	else if (w.max >= pos)
		add(st->r, REFS_STRICT_ERR, "S11", "F-WR-036",
		    "checkpoint log position 0x%llx is not past the newest log entry 0x%llx",
		    (unsigned long long)pos, (unsigned long long)w.max);
}

/*
 * S15: the two log control blocks in the form the driver accepts
 * (F-LOG-003 control-block note, F-LOG-004, F-LOG-008, F-LOG-009), and +0x04
 * of every block of the log the volume signature. Windows mounts a volume
 * whose control blocks fail these without its log and logs event 137
 * (3.4) or 138 (3.7, 3.14), status 0xC03D0202 (F-LOG-003); the format
 * captures pass every rule.
 */
#define LOGB_SIZE		4096
#define LOGB_REC		0x78	/* record header (F-LOG-004) */
#define LOGB_CTL_PAYLOAD	0xE48	/* the control area (F-LOG-003) */

static u32 log_csum(const u8 *blk)
{
	u64 acc = 0;
	u32 i;

	/* F-LOG-008, one 4 KiB chunk, +0x80 taken as zero */
	for (i = 0; i < LOGB_SIZE; i += 8)
		if (i != 0x80)
			acc ^= refs_le64(blk + i);
	return (u32)((acc ^ (acc >> 32)) & 0xFFFFFFFFULL);
}

/*
 * F-LOG-009: the area's log range is the logfile row's (F-LOG-001) in 4 KiB
 * log blocks: the row's clusters times cluster size / 4096
 */
static bool ctl_range_ok(const struct refs_log_info *li, const u8 *a, u32 cs)
{
	u64 k = cs / LOGB_SIZE;

	return refs_le64(a + 0x08) == li->start * k &&
	       refs_le64(a + 0x10) == li->end * k;
}

/*
 * A 3.14 volume with boot sector flag 0x20 clear and checkpoint flag
 * 0x2000 clear whose control record has payload offset 0x38: a Windows 11
 * upgrade kept the 3.4-form log, which Windows 11 mounts and Server 2025
 * replaces without loss (F-WR-125 Q-110 (4)). With checkpoint flag 0x2000
 * set Server 2025 has mounted the volume and never leaves 0x38: an error.
 */
#define CKPT_FLAG_SRV2025	0x2000

static bool kept_log38(const struct strict *st, u32 poff)
{
	return st->vol->vbr.minor == 14 && poff == 0x38 &&
	       !(st->vol->vbr.flags & REFS_VBR_FLAG_LINKS) &&
	       !(st->vol->ck.flags & CKPT_FLAG_SRV2025);
}

/* The first rule a control block breaks, in the order the facts give them */
static const char *ctl_rule(const struct strict *st,
			    const struct refs_log_info *li, const u8 *b)
{
	u32 poff = refs_le32(b + LOGB_REC + 0x28), area = LOGB_REC + poff;

	/* the entry header (F-LOG-003) */
	if (memcmp(b, "MLog", 4))
		return "no MLog signature";
	if (refs_le32(b + 0x04) != st->vol->sb.volsig)
		return "+0x04 is not the volume signature (F-BTREE-004)";
	if (refs_le32(b + 0x08) != 1 || refs_le32(b + 0x0C) != LOGB_SIZE ||
	    refs_le32(b + 0x38) != 1 || refs_le32(b + 0x3C) != 1 ||
	    refs_le32(b + 0x54) != LOGB_REC)
		return "entry header sizes";
	if (refs_le64(b + 0x28) || refs_le64(b + 0x30))
		return "entry LSN or previous LSN not 0";
	/* the control record (F-LOG-003, F-LOG-004) */
	if (refs_le64(b + LOGB_REC))
		return "record LSN not 0";
	if (refs_le32(b + LOGB_REC + 0x20) != LOGB_CTL_PAYLOAD)
		return "payload length not 0xE48";
	if (poff != 0x38 && poff != 0x40)
		return "payload offset neither 0x38 nor 0x40";
	/*
	 * the 3.14 driver refuses a payload offset below 0x40 (F-LOG-004);
	 * a Windows 11 upgrade keeps the 0x38 log (boot sector flag 0x20 and
	 * checkpoint flag 0x2000 clear, F-WR-125): ctl_block() warns
	 */
	if (st->vol->vbr.minor == 14 && poff != 0x40 && !kept_log38(st, poff) &&
	    !(st->upg_half && poff == 0x38))
		return "payload offset not 0x40 (3.14)";
	if (refs_le32(b + LOGB_REC + 0x30) != 1)
		return "record type not 1 (control)";
	/* the control area (F-LOG-009, F-WR-036) */
	if (!ctl_range_ok(li, b + area, st->vol->vbr.cluster_size))
		return "log range is not the logfile row's in 4 KiB blocks (F-LOG-001, F-LOG-009)";
	if (memcmp(b + area + 0x28, b + 0x10, 16))
		return "control area GUID not the block's (F-WR-036)";
	if (!(refs_le32(b + area + 0x3C) & 0x1))
		return "flag 0x1 (checksums) clear";
	/* the checksum, on because flag 0x1 is set (F-LOG-008) */
	if (refs_le64(b + 0x80) != log_csum(b))
		return "checksum (F-LOG-008)";
	if (refs_le32(b + area + 0x40) != 1)
		return "+0x40 not 1";
	return NULL;
}

static void ctl_block(struct strict *st, const struct refs_log_info *li,
		      int i, const u8 *b)
{
	const char *bad = ctl_rule(st, li, b);
	u64 seq;

	if (bad) {
		add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-003",
		    "log control block %d (cluster 0x%llx): %s (Windows mounts without the log)",
		    i, (unsigned long long)li->control[i], bad);
		return;
	}
	seq = refs_le64(b + LOGB_REC + refs_le32(b + LOGB_REC + 0x28));
	if ((seq & 1) != !i)
		add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-009",
		    "log control block %d holds sequence 0x%llx: odd ones go to the first block",
		    i, (unsigned long long)seq);
	if (st->upg_half && !kept_log38(st, 0x38) && st->vol->vbr.minor == 14 &&
	    refs_le32(b + LOGB_REC + 0x28) == 0x38)
		add(st->r, REFS_STRICT_WARN, "S15", "F-WR-126",
		    "log control block %d (cluster 0x%llx): payload offset 0x38, the old log of a half-done refs-upgrade (the second run writes the new one)",
		    i, (unsigned long long)li->control[i]);
	else if (kept_log38(st, refs_le32(b + LOGB_REC + 0x28)))
		add(st->r, REFS_STRICT_WARN, "S15", "F-WR-125",
		    "log control block %d (cluster 0x%llx): payload offset 0x38 on 3.14, the log a Windows 11 upgrade keeps (Windows 11 mounts it, Server 2025 replaces it at its first mount)",
		    i, (unsigned long long)li->control[i]);
}

static int no_rec(void *ctx, const struct refs_log_rec *rec)
{
	return 0;
}

static void check_log_blocks(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	struct refs_log_info li;
	u8 *b;
	int i, ret;

	ret = refs_log_find(vol, &li);
	if (ret) {
		/* S11 reports it on a clean volume, and returns before on others */
		if (!st->r->clean)
			add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-001",
			    "log not found (%d): its control blocks are not checked",
			    ret);
		return;
	}
	b = malloc(vol->vbr.cluster_size);
	if (!b)
		return;
	for (i = 0; i < 2; i++) {
		if (li.control[i] >= vol->vbr.clusters ||
		    refs_read_cluster(vol->dev, &vol->vbr, li.control[i], b)) {
			add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-001",
			    "log control block %d (cluster 0x%llx) unreadable",
			    i, (unsigned long long)li.control[i]);
			continue;
		}
		ctl_block(st, &li, i, b);
	}
	free(b);
	/* the entries of the log: +0x04 the volume signature too */
	if (!refs_log_walk(vol, &li, true, no_rec, NULL) && li.sig_bad)
		add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-003",
		    "%llu log entries without the volume signature at +0x04",
		    (unsigned long long)li.sig_bad);
}

/* S2: both object table copies hold the same rows (F-WR-015) */
struct pair_walk {
	u64 rows;
	u64 hash;
};

static int hash_row(void *ctx, const struct refs_row *row)
{
	struct pair_walk *w = ctx;
	u32 i;

	w->rows++;
	/* FNV-1a over key and value, row by row in key order */
	for (i = 0; i < row->key_len; i++)
		w->hash = (w->hash ^ row->key[i]) * 0x100000001b3ULL;
	w->hash = (w->hash ^ 0xFF) * 0x100000001b3ULL;
	for (i = 0; i < row->val_len; i++)
		w->hash = (w->hash ^ row->val[i]) * 0x100000001b3ULL;
	w->hash = (w->hash ^ 0xFE) * 0x100000001b3ULL;
	return 0;
}

static void global_tree(struct refs_volume *vol, int i, struct refs_tree *t)
{
	const struct refs_global_root *g = &vol->ck.groots[i];

	memset(t, 0, sizeof(*t));
	t->pc = &vol->pc;
	t->cmap = g->real ? NULL : &vol->cmap;
	t->root = &vol->ck.roots[i];
	t->table_id = g->table_id;
	if (i == REFS_ROOT_OBJECT || i == REFS_ROOT_OBJECT2)
		t->cmp = refs_cmp_obj_key;
}

/*
 * S16: the data block of the container table roots (F-CONT-019): +0x00 is
 * the highest container ID. The values rest on fresh-format captures, so a
 * missing block, a higher value and two different roots are warnings; a
 * value below the highest container ID is an error: refsutil sizes its
 * cluster map from it and fails with an access violation on such a volume
 * (F-CONT-019, D and V: Server 2025, 3.14 at 4 KiB).
 */
#define CONT_BLOCK_OFF		(IROOT_OFF + IROOT_AREA)	/* page +0x78 */
#define CONT_BLOCK_LEN		0xC8

static void check_cont_roots(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	struct refs_page *pg[2] = {};
	static const int idx[2] = { REFS_ROOT_CONTAINER, REFS_ROOT_CONTAINER2 };
	u64 hi = 0;
	u32 i;

	for (i = 0; i < vol->cmap.count; i++)
		if (vol->cmap.e[i].id > hi)
			hi = vol->cmap.e[i].id;
	for (i = 0; i < 2; i++) {
		struct refs_tree t;
		u64 v;

		global_tree(vol, idx[i], &t);
		if (refs_tree_root(&t, &pg[i]) ||
		    pg[i]->ihdr < CONT_BLOCK_OFF + CONT_BLOCK_LEN) {
			add(st->r, REFS_STRICT_WARN, "S16", "F-CONT-019",
			    "container table root %d: no root data block", idx[i]);
			continue;
		}
		v = refs_le64(pg[i]->data + CONT_BLOCK_OFF);
		if (v != hi)
			add(st->r, v < hi ? REFS_STRICT_ERR : REFS_STRICT_WARN,
			    "S16", "F-CONT-019",
			    "container table root %d: highest container ID 0x%llx, the table's is 0x%llx (refsutil sizes its map from it)",
			    idx[i], (unsigned long long)v,
			    (unsigned long long)hi);
	}
	if (pg[0] && pg[1] && pg[0]->ihdr >= CONT_BLOCK_OFF + CONT_BLOCK_LEN &&
	    pg[1]->ihdr >= CONT_BLOCK_OFF + CONT_BLOCK_LEN &&
	    memcmp(pg[0]->data + CONT_BLOCK_OFF, pg[1]->data + CONT_BLOCK_OFF,
		   CONT_BLOCK_LEN))
		add(st->r, REFS_STRICT_WARN, "S16", "F-CONT-019",
		    "container table roots 7 and 8 hold different data blocks");
	for (i = 0; i < 2; i++)
		if (pg[i])
			refs_page_put(pg[i]);
}

static void check_obj_copies(struct strict *st)
{
	struct pair_walk w[2] = { { 0, 0xcbf29ce484222325ULL },
				  { 0, 0xcbf29ce484222325ULL } };
	static const int roots[2] = { REFS_ROOT_OBJECT, REFS_ROOT_OBJECT2 };
	struct refs_tree t;
	int i, ret;

	for (i = 0; i < 2; i++) {
		global_tree(st->vol, roots[i], &t);
		ret = refs_tree_iter(&t, hash_row, &w[i], NULL);
		if (ret) {
			add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-029",
			    "object table copy %d unreadable (%d)", roots[i], ret);
			return;
		}
	}
	if (w[0].rows != w[1].rows || w[0].hash != w[1].hash)
		add(st->r, REFS_STRICT_ERR, "S2", "F-WR-015",
		    "the object table copies differ (%llu and %llu rows)",
		    (unsigned long long)w[0].rows,
		    (unsigned long long)w[1].rows);
}

/* S6, S7: the allocator rows and the tables' own summary (F-WR-016/018) */
struct alloc_walk {
	struct strict *st;
	u64 table;
	u64 rows;
	u64 free;
	u64 covered;
	u64 next;		/* first cluster after the previous row */
	bool gap;
	bool bad;
};

static u64 popcount_bits(const u8 *p, u64 nbits)
{
	u64 n = 0, i;

	for (i = 0; i < nbits / 8; i++)
		n += __builtin_popcount(p[i]);
	if (nbits % 8)
		n += __builtin_popcount(p[i] & ((1u << (nbits % 8)) - 1));
	return n;
}

static int keep_row(struct strict *st, u64 table, u64 start, u64 len,
		    const struct refs_row *row, u16 kind, u16 cnt)
{
	struct arow *a;
	bool bm = row->val[ALLOC_BMOFF] == ALLOC_BITMAP &&
		  (u64)(row->val_len - ALLOC_BITMAP) * 8 >= len;

	if (st->nrows == st->rcap) {
		u32 cap = st->rcap ? 2 * st->rcap : 64;
		void *n = realloc(st->rows, cap * sizeof(*st->rows));

		if (!n)
			return -ENOMEM;
		st->rows = n;
		st->rcap = cap;
	}
	a = &st->rows[st->nrows];
	memset(a, 0, sizeof(*a));
	a->table = table;
	a->start = start;
	a->len = len;
	if (bm) {
		u8 *copy = malloc((len + 7) / 8);

		if (!copy)
			return -ENOMEM;
		memcpy(copy, row->val + ALLOC_BITMAP, (len + 7) / 8);
		a->bm = copy;
		a->bitmap = true;
	} else {
		a->used = kind == ALLOC_KIND_WHOLE && cnt == 0;
	}
	st->nrows++;
	return 0;
}

static int alloc_row(void *ctx, const struct refs_row *row)
{
	struct alloc_walk *a = ctx;
	struct refs_strict_report *r = a->st->r;
	u64 start, len, set, free;
	u16 cnt, kind;

	a->rows++;
	if (row->key_len < 16 || row->val_len < ALLOC_BITMAP) {
		add(r, REFS_STRICT_ERR, "S6", "F-WR-016",
		    "table 0x%llx: allocator row of %u/%u bytes",
		    (unsigned long long)a->table, row->key_len, row->val_len);
		a->bad = true;
		s8_skip(a->st, "an allocator row is damaged");
		return 0;
	}
	start = refs_le64(row->key);
	len = refs_le64(row->key + 8);
	cnt = refs_le16(row->val + ALLOC_FREE);
	kind = refs_le16(row->val + ALLOC_KIND);
	if (refs_le64(row->val) != start || refs_le64(row->val + 8) != len)
		add(r, REFS_STRICT_ERR, "S6", "F-WR-016",
		    "table 0x%llx: row 0x%llx: value does not repeat the key",
		    (unsigned long long)a->table, (unsigned long long)start);
	if (start < a->next)
		add(r, REFS_STRICT_ERR, "S6", "F-WR-016",
		    "table 0x%llx: rows overlap at cluster 0x%llx",
		    (unsigned long long)a->table, (unsigned long long)start);
	else if (start > a->next)
		a->gap = true;
	a->next = start + len;
	a->covered += len;

	if (row->val[ALLOC_BMOFF] == ALLOC_BITMAP &&
	    (kind == ALLOC_KIND_BITMAP || kind == ALLOC_KIND_EMPTY5 ||
	     kind == ALLOC_KIND_EMPTY9)) {
		if ((u64)(row->val_len - ALLOC_BITMAP) * 8 < len) {
			add(r, REFS_STRICT_ERR, "S6", "F-WR-016",
			    "table 0x%llx: row 0x%llx: bitmap shorter than 0x%llx clusters",
			    (unsigned long long)a->table,
			    (unsigned long long)start, (unsigned long long)len);
			s8_skip(a->st, "an allocator row is damaged");
			return 0;
		}
		set = popcount_bits(row->val + ALLOC_BITMAP, len);
		free = len - set;
		if (cnt != free)
			add(r, REFS_STRICT_ERR, "S6", "F-WR-016",
			    "table 0x%llx: row 0x%llx: free count %u, bitmap %llu",
			    (unsigned long long)a->table,
			    (unsigned long long)start, cnt,
			    (unsigned long long)free);
		if (kind != ALLOC_KIND_BITMAP && set)
			add(r, REFS_STRICT_WARN, "S6", "F-WR-016",
			    "table 0x%llx: row 0x%llx: kind %u with clusters marked",
			    (unsigned long long)a->table,
			    (unsigned long long)start, kind);
	} else if (kind == ALLOC_KIND_RESV6 && !row->val[ALLOC_BMOFF] &&
		   a->table == 0x21 && a->st->vol->vbr.flags == VBR_FROM31) {
		if (cnt != len && !(len > ALLOC_FREE_MAX && cnt == ALLOC_FREE_MAX))
			add(r, REFS_STRICT_ERR, "S6", "F-WR-125",
			    "table 0x21: row 0x%llx of flags 0x6: free count %u of 0x%llx (all free)",
			    (unsigned long long)start, cnt,
			    (unsigned long long)len);
		free = len;
	} else if (kind == ALLOC_KIND_WHOLE && !row->val[ALLOC_BMOFF]) {
		if (cnt == 0) {
			free = 0;
		} else if (cnt == len ||
			   (len > ALLOC_FREE_MAX && cnt == ALLOC_FREE_MAX)) {
			free = len;
		} else {
			add(r, REFS_STRICT_ERR, "S6", "F-WR-016",
			    "table 0x%llx: row 0x%llx without bitmap: free count %u of 0x%llx",
			    (unsigned long long)a->table,
			    (unsigned long long)start, cnt,
			    (unsigned long long)len);
			free = cnt;
		}
	} else {
		add(r, REFS_STRICT_WARN, "S6", "F-WR-016",
		    "table 0x%llx: row 0x%llx: kind %u, bitmap offset 0x%x not known",
		    (unsigned long long)a->table, (unsigned long long)start,
		    kind, row->val[ALLOC_BMOFF]);
		free = cnt;
	}
	a->free += free;
	return keep_row(a->st, a->table, start, len, row, kind, cnt);
}

static int read_summary(struct strict *st, int root, u64 *total, u64 *free)
{
	struct refs_volume *vol = st->vol;
	const struct refs_global_root *g = &vol->ck.groots[root];
	struct refs_page *pg;
	u32 ihdr;
	int ret;

	ret = refs_page_read(&vol->pc, g->real ? NULL : &vol->cmap,
			     &vol->ck.roots[root], g->table_id, REFS_PAGE_ROOT,
			     &pg);
	if (ret)
		return ret;
	ihdr = refs_le32(pg->data + IROOT_OFF);
	if (ihdr < IROOT_AREA + SUM_FREE + 8 ||
	    pg->size < IROOT_OFF + IROOT_AREA + SUM_FREE + 8) {
		refs_page_put(pg);
		return -REFS_EFSCORRUPTED;
	}
	*total = refs_le64(pg->data + IROOT_OFF + IROOT_AREA + SUM_TOTAL);
	*free = refs_le64(pg->data + IROOT_OFF + IROOT_AREA + SUM_FREE);
	refs_page_put(pg);
	return 0;
}

/*
 * Total Reserved (F-WR-096) as the writer computes it (refs_alloc_reserve()),
 * so a test can compare it before and after a fill (spec 038 T018: the
 * writer never takes from it). Versions the writer does not know: not shown.
 */
static void strict_reserve(struct strict *st)
{
	struct refs_alloc *al;

	if (st->vol->vbr.minor != 4 && st->vol->vbr.minor != 7 &&
	    st->vol->vbr.minor != 14)
		return;
	al = calloc(1, sizeof(*al));
	if (!al)
		return;
	if (!refs_alloc_open(st->vol, NULL, al)) {
		st->r->have_reserve = !refs_alloc_reserve(al, &st->r->reserve);
		refs_alloc_release(al);
	}
	free(al);
}

static void check_alloc_table(struct strict *st, int root)
{
	struct refs_volume *vol = st->vol;
	struct alloc_walk a = { .st = st };
	struct refs_tree t;
	u64 total, free;
	int ret;

	global_tree(vol, root, &t);
	a.table = t.table_id;
	ret = refs_tree_iter(&t, alloc_row, &a, NULL);
	st->r->alloc_rows += a.rows;
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-WR-016",
		    "allocator table 0x%llx unreadable (%d)",
		    (unsigned long long)a.table, ret);
		return;
	}
	/* table 0x22's summary is not understood yet (F-WR-018, H) */
	if (root == REFS_ROOT_ALLOC_SMALL)
		return;
	ret = read_summary(st, root, &total, &free);
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S7", "F-WR-018",
		    "table 0x%llx: root summary unreadable (%d)",
		    (unsigned long long)a.table, ret);
		return;
	}
	if (free != a.free)
		add(st->r, REFS_STRICT_ERR, "S7", "F-WR-018",
		    "table 0x%llx: root says %llu free clusters, its rows %llu",
		    (unsigned long long)a.table, (unsigned long long)free,
		    (unsigned long long)a.free);
	if (root == REFS_ROOT_ALLOC_MEDIUM) {
		st->r->alloc_free = a.free;
		if (total != vol->vbr.clusters)
			add(st->r, REFS_STRICT_ERR, "S7", "F-WR-018",
			    "table 0x21: root says %llu clusters, the volume has %llu",
			    (unsigned long long)total,
			    (unsigned long long)vol->vbr.clusters);
		/*
		 * 3.7, 3.14: rows for the whole volume (F-WR-017); the tables
		 * are of the checkpoint's version (a half-done refs-upgrade
		 * has the source's under the target's VBR)
		 */
		if (vol->ck.minor != 4 &&
		    (a.gap || a.next != vol->vbr.clusters))
			add(st->r, REFS_STRICT_ERR, "S6", "F-WR-017",
			    "table 0x21: rows do not cover the volume (end 0x%llx of 0x%llx%s)",
			    (unsigned long long)a.next,
			    (unsigned long long)vol->vbr.clusters,
			    a.gap ? ", with gaps" : "");
	} else if (total != a.covered) {
		add(st->r, REFS_STRICT_ERR, "S7", "F-WR-018",
		    "table 0x%llx: root says it covers %llu clusters, its rows %llu",
		    (unsigned long long)a.table, (unsigned long long)total,
		    (unsigned long long)a.covered);
	}
}

/*
 * S8: what owns clusters (F-WR-035). Extent rows by their flags: written
 * (0x50, 0xD0, 0x150), unwritten (0x40), a weak copy (0x450) and the 3.7
 * tombstone (0x58) own their clusters; the 3.14 tombstone (0x48) and a row
 * that maps no data (0x60) do not. Clusters named twice count once.
 */
struct ext_own {
	struct strict *st;
	const struct refs_entry *e;
};

static int ext_row(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
		   u16 flags)
{
	struct ext_own *x = ctx;
	struct strict *st = x->st;
	u64 lcn, got;
	u32 ci;
	int ret;

	switch (flags) {
	case 0x50: case 0xD0: case 0x150: case 0x40: case 0x450: case 0x58:
		break;
	case 0x48: case 0x60:
		return 0;
	default:
		add(st->r, REFS_STRICT_WARN, "S8", "F-WR-035",
		    "file 0x%llx:0x%llx: extent flags 0x%x not described",
		    (unsigned long long)x->e->dir_id,
		    (unsigned long long)x->e->file_number, flags);
		s8_skip(st, "extent flags not described");
		return 0;
	}
	while (count) {
		ret = refs_vlcn_map(&st->vol->cmap, vlcn, count, &lcn, &got,
				    &ci);
		if (ret == REFS_XLAT_COMPRESSED) {
			s8_skip(st, "compressed data (not covered, F-WR-035)");
			return 0;
		}
		if (ret || !got) {
			add(st->r, REFS_STRICT_ERR, "S1", "F-CONT-011",
			    "file 0x%llx:0x%llx: extent at virtual 0x%llx not mapped (%d)",
			    (unsigned long long)x->e->dir_id,
			    (unsigned long long)x->e->file_number,
			    (unsigned long long)vlcn, ret);
			s8_skip(st, "an extent cannot be placed");
			return 0;
		}
		own(st, lcn, got);
		vlcn += got;
		count -= got;
	}
	return 0;
}

static void own_extents(struct strict *st, struct refs_stream *s,
			const struct refs_entry *e)
{
	struct ext_own x = { st, e };
	int ret;

	ret = refs_stream_extents(s, ext_row, &x);
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-WR-035",
		    "file 0x%llx:0x%llx: extents unreadable (%d)",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number, ret);
		s8_skip(st, "extents unreadable");
	}
}

struct named_own {
	struct strict *st;
	const struct refs_recval *rv;
	const struct refs_entry *e;
};

static int named_one(void *ctx, const struct refs_stream_ent *se)
{
	struct named_own *n = ctx;
	struct refs_stream *s;
	int ret;

	/* snapshots are layers of a stream set: walked with the set */
	if (se->snapshot || se->resident)
		return 0;
	ret = refs_stream_open_rec(n->st->vol, n->rv, REFS_S_NAMED,
				   se->name, se->name_len, &s);
	if (ret) {
		add(n->st->r, REFS_STRICT_ERR, "S1", "F-STRM-002",
		    "file 0x%llx:0x%llx: a named stream is unreadable (%d)",
		    (unsigned long long)n->e->dir_id,
		    (unsigned long long)n->e->file_number, ret);
		s8_skip(n->st, "a named stream is unreadable");
		return 0;
	}
	own_extents(n->st, s, n->e);
	refs_stream_close(s);
	return 0;
}

static int attr_none(void *ctx, const struct refs_attr *a)
{
	return 0;
}

static void own_named(struct strict *st, const struct refs_recval *rv,
		      const struct refs_entry *e, bool streams)
{
	struct named_own n = { st, rv, e };
	int ret;

	/* the record's own pages (a record of more than one page) */
	if (refs_attr_iter(st->vol, rv, attr_none, NULL))
		s8_skip(st, "a record is unreadable");
	/*
	 * The format-time files of the system directory own no cluster
	 * (F-WR-037); the Reparse Index's resident $R is not listed
	 */
	if (!streams)
		return;
	ret = refs_stream_list_rec(st->vol, rv, named_one, &n);
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-STRM-002",
		    "file 0x%llx:0x%llx: named streams unreadable (%d)",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number, ret);
		s8_skip(st, "named streams unreadable");
	}
}

/* Every global table and every object's table, pages marked as read */
static int row_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

static int own_object(void *ctx, const struct refs_object *o)
{
	struct strict *st = ctx;
	struct refs_tree t = { .pc = &st->vol->pc, .cmap = &st->vol->cmap,
			       .root = &o->root, .table_id = o->id };

	struct refs_tree_info ti;

	if (refs_tree_iter(&t, row_none, NULL, &ti)) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-OBJ-005",
		    "table of object 0x%llx unreadable",
		    (unsigned long long)o->id);
		s8_skip(st, "a table is unreadable");
	} else if (ti.rows > ti.root_rows ||
		   (ti.rows < ti.root_rows &&
		    ti.schema == REFS_SCHEMA_DIRECTORY)) {
		/*
		 * Exact on every folder Windows wrote cleanly, and never
		 * below the rows on other tables (some 3.4 ones are above);
		 * Server 2025's failed renames and moves on an upgraded 3.4
		 * volume leave a folder's above or below its rows, and
		 * Windows never repairs or uses it (F-BTREE-024, F-WR-125
		 * Q-111): a warning
		 */
		add(st->r, REFS_STRICT_WARN, "S1", "F-BTREE-024",
		    "table of object 0x%llx: row count %llu for %llu rows",
		    (unsigned long long)o->id,
		    (unsigned long long)ti.root_rows,
		    (unsigned long long)ti.rows);
	}
	return 0;
}

static void own_tables(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	struct refs_tree_info ti;
	struct refs_tree t;
	int i;

	for (i = 0; i < (int)vol->ck.nroots; i++) {
		global_tree(vol, i, &t);
		if (refs_tree_iter(&t, row_none, NULL, &ti)) {
			add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-029",
			    "global table %d unreadable", i);
			s8_skip(st, "a table is unreadable");
		} else if (ti.rows > ti.root_rows) {
			/* above them is Windows' own (F-BTREE-024, F-V31-014) */
			add(st->r, REFS_STRICT_WARN, "S1", "F-BTREE-024",
			    "global table %d: row count %llu for %llu rows", i,
			    (unsigned long long)ti.root_rows,
			    (unsigned long long)ti.rows);
		}
	}
	if (refs_obj_iter(vol, own_object, st))
		s8_skip(st, "the object table is unreadable");
}

/* The fixed set (F-WR-033), every part from the volume's own fields */
#define FIXED_LOW		0x24	/* clusters 0 to 0x23 */
#define CTL_RUN_BYTES		16384	/* the control block run (H beyond 4/64 KiB) */

static void own_fixed(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	u32 cs = vol->vbr.cluster_size, i;
	struct refs_log_info li;
	u64 run;

	own(st, 0, FIXED_LOW);
	for (i = 0; i < st->nrows; i++)
		if (st->rows[i].table == 0x22 && st->rows[i].start == FIXED_LOW)
			own(st, FIXED_LOW, st->rows[i].len);
	for (i = 0; i < REFS_SUPB_CKPT_COUNT; i++)
		own(st, vol->sb.ckpt_lcn[i], vol->vbr.clusters_per_page);
	if (refs_log_find(vol, &li)) {
		s8_skip(st, "the log is not found");
		return;
	}
	run = CTL_RUN_BYTES / cs ? CTL_RUN_BYTES / cs : 1;
	own(st, li.control[0], run);
	own(st, li.control[1], 1);
	own(st, st->nclusters - 4, 4);
}

/*
 * The comparison of F-WR-034. A cluster is allocated when a bitmap row of
 * any table has its bit set, or it lies in a 0x21 row without a bitmap and
 * with free 0, or (3.4) in no 0x21 row; free when its bit is clear or it
 * lies in an all-free row. Bitmap rows compare exactly with the owners; in
 * a used range every cluster must be owned, except the log's range (its
 * owner is the log). A cluster inside any row of table 0x20 or 0x22,
 * whatever its start and length, belongs to that allocator: its row says
 * whether it is allocated, not table 0x21 (which marks 3.1's bands
 * allocated as a whole, F-WR-125 Q-110 (3)).
 */
struct mismatch {
	u64 start;
	u64 len;
	bool owned;		/* owned but free, or marked but not owned */
};

#define S8_LIST_MAX		10

/*
 * Every Server 2025 upgrade of a 3.4 volume (3.14, boot sector flags word
 * 0x06) leaves one 16 KiB page run allocated that nothing names, and
 * Windows never frees it (F-WR-125 Q-107 (4)): a warning as F-WR-067's,
 * named for what it is. Any other unowned run stays a leak (F-WR-038).
 */
#define UPGRADE_SLOT_BYTES	16384

static bool upgrade_slot(const struct strict *st, const struct mismatch *m)
{
	const struct refs_vbr *v = &st->vol->vbr;

	return v->minor == 14 && v->flags == 0x6 &&
	       m->len * v->cluster_size == UPGRADE_SLOT_BYTES;
}

static void flush_run(struct strict *st, struct mismatch *m, u64 *runs)
{
	if (!m->len)
		return;
	/*
	 * In use but free is damage; allocated but unowned is a leak, which
	 * Windows itself leaves after a power cut and refsutil leak reports
	 * as leaked clusters (F-WR-038): a warning, which the write test lab
	 * still counts against a Linux-written volume
	 */
	if (m->owned) {
		if (runs[0]++ < S8_LIST_MAX)
			add(st->r, REFS_STRICT_ERR, "S8", "F-WR-034",
			    "clusters 0x%llx+0x%llx are in use but free in the allocator",
			    (unsigned long long)m->start,
			    (unsigned long long)m->len);
	} else if (runs[1]++ < S8_LIST_MAX) {
		if (upgrade_slot(st, m))
			add(st->r, REFS_STRICT_WARN, "S8", "F-WR-125",
			    "clusters 0x%llx+0x%llx are allocated but nothing owns them (the page slot a Server 2025 upgrade of 3.4 leaves)",
			    (unsigned long long)m->start,
			    (unsigned long long)m->len);
		else
			add(st->r, REFS_STRICT_WARN, "S8", "F-WR-038",
			    "clusters 0x%llx+0x%llx are allocated but nothing owns them (leaked, as refsutil leak reports)",
			    (unsigned long long)m->start,
			    (unsigned long long)m->len);
	}
	m->len = 0;
}

static void note(struct strict *st, struct mismatch *m, u64 *runs, u64 c,
		 bool owned)
{
	if (m->len && (m->owned != owned || m->start + m->len != c))
		flush_run(st, m, runs);
	if (!m->len) {
		m->start = c;
		m->owned = owned;
	}
	m->len++;
}

static void check_exact(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	u64 n = st->nclusters, c, runs[2] = {}, bad = 0;
	u8 *cover, *set, *sub, *subset;
	struct refs_log_info li;
	struct mismatch m = {};
	u32 i;
	int k;

	cover = calloc((n + 7) / 8, 1);
	set = calloc((n + 7) / 8, 1);
	sub = calloc((n + 7) / 8, 1);
	subset = calloc((n + 7) / 8, 1);
	if (!cover || !set || !sub || !subset || refs_log_find(vol, &li)) {
		s8_skip(st, cover && set && sub && subset ?
			"the log is not found" : "out of memory");
		goto out;
	}
	/*
	 * every row of tables 0x20 and 0x22 (one cluster may be in two), and
	 * the bitmap rows of table 0x21; table 0x22's row at 0x24 is part of
	 * the fixed set, which table 0x21 marks (F-WR-033): its bitmap only
	 * adds to 0x21's, as before Q-110
	 */
	for (i = 0; i < st->nrows; i++) {
		const struct arow *a = &st->rows[i];
		bool small = a->table != 0x21 &&
			     !(a->table == 0x22 && a->start == FIXED_LOW);

		if ((!a->bitmap && !small) || a->start >= n)
			continue;
		for (c = 0; c < a->len && a->start + c < n; c++) {
			u64 x = a->start + c;
			bool b = a->bitmap ? bit(a->bm, c) : a->used;

			(small ? sub : cover)[x / 8] |= 1 << (x % 8);
			if (b)
				(small ? subset : set)[x / 8] |= 1 << (x % 8);
		}
	}
	/* the 0x21 rows in key order: used, all free, or (3.4) no row */
	k = 0;
	for (c = 0; c < n; c++) {
		bool own_c = bit(st->owned, c), used;
		const struct arow *r21 = NULL;

		if (bit(sub, c)) {
			if (own_c != bit(subset, c)) {
				note(st, &m, runs, c, own_c);
				bad++;
			}
			continue;
		}
		if (bit(cover, c)) {
			if (own_c != bit(set, c)) {
				note(st, &m, runs, c, own_c);
				bad++;
			}
			continue;
		}
		if (c >= li.start && c < li.end)
			continue;		/* the log's own range */
		while (k < (int)st->nrows &&
		       (st->rows[k].table != 0x21 ||
			st->rows[k].start + st->rows[k].len <= c))
			k++;
		if (k < (int)st->nrows && st->rows[k].start <= c)
			r21 = &st->rows[k];
		used = r21 ? r21->used : vol->ck.minor == 4;
		if (used != own_c) {
			note(st, &m, runs, c, own_c);
			bad++;
		}
	}
	flush_run(st, &m, runs);
	if (runs[0] > S8_LIST_MAX || runs[1] > S8_LIST_MAX)
		add(st->r, runs[0] ? REFS_STRICT_ERR : REFS_STRICT_WARN,
		    "S8", "F-WR-034",
		    "%llu clusters in %llu runs differ in all (the first %u of each kind listed)",
		    (unsigned long long)bad,
		    (unsigned long long)(runs[0] + runs[1]), S8_LIST_MAX);
out:
	free(cover);
	free(set);
	free(sub);
	free(subset);
}

/* S4, S5: records against their data and their names */
static struct file_ent *file_slot(struct strict *st, u64 dir, u64 num)
{
	u64 h, i;

	if (st->nfiles * 2 >= st->cap) {
		u64 cap = st->cap ? 2 * st->cap : 1024, j;
		struct file_ent *n = calloc(cap, sizeof(*n));

		if (!n)
			return NULL;
		for (j = 0; j < st->cap; j++) {
			struct file_ent *o = &st->files[j];

			if (!o->used)
				continue;
			h = (o->dir * 0x9E3779B97F4A7C15ULL ^ o->num) & (cap - 1);
			while (n[h].used)
				h = (h + 1) & (cap - 1);
			n[h] = *o;
		}
		free(st->files);
		st->files = n;
		st->cap = cap;
	}
	h = (dir * 0x9E3779B97F4A7C15ULL ^ num) & (st->cap - 1);
	for (i = 0; i < st->cap; i++, h = (h + 1) & (st->cap - 1)) {
		if (!st->files[h].used) {
			st->files[h].used = true;
			st->files[h].dir = dir;
			st->files[h].num = num;
			st->nfiles++;
			return &st->files[h];
		}
		if (st->files[h].dir == dir && st->files[h].num == num)
			return &st->files[h];
	}
	return NULL;
}

static void check_file(struct strict *st, const struct refs_entry *e)
{
	struct refs_strict_report *r = st->r;
	struct refs_stream_info si;
	struct refs_stream *s;
	struct refs_recval rv;
	bool sys0;
	u64 alloc;
	int ret;

	ret = refs_ns_record(st->ns, e, &rv);
	if (ret) {
		add(r, REFS_STRICT_ERR, "S1", "F-NS-008",
		    "file 0x%llx:0x%llx: record not found (%d)",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number, ret);
		return;
	}
	ret = refs_stream_open_rec(st->vol, &rv, REFS_S_DATA_RAW, NULL, 0, &s);
	sys0 = e->dir_id == REFS_DIR_SYSTEM && !rv.rec.size &&
	       !rv.rec.alloc_size;
	if (ret == -ENODATA) {
		/*
		 * Without a data attribute: valid for the format-time files of
		 * the system directory, whose sizes are 0 (F-WR-037); seen
		 * nowhere else, so a warning there
		 */
		if (!sys0)
			add(r, REFS_STRICT_WARN, "S4", "F-WR-037",
			    "file 0x%llx:0x%llx: no data attribute",
			    (unsigned long long)e->dir_id,
			    (unsigned long long)e->file_number);
	} else if (ret == -EOPNOTSUPP) {
		add(r, REFS_STRICT_INFO, "S4", "F-REC-017",
		    "file 0x%llx:0x%llx: data stream not supported, sizes not checked",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number);
	} else if (ret) {
		add(r, REFS_STRICT_ERR, "S1", "F-REC-017",
		    "file 0x%llx:0x%llx: data stream unreadable (%d)",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number, ret);
	} else {
		refs_stream_stat(s, &si);
		/*
		 * The change journal's record holds no sizes (F-USN-001), nor
		 * do the other system files (F-WR-037): 0/0 in 0x520 is not
		 * compared with the data
		 */
		if (sys0)
			goto extents;
		if (rv.rec.size != si.size)
			add(r, REFS_STRICT_ERR, "S4", "F-REC-017",
			    "file 0x%llx:0x%llx: record size %llu, data %llu",
			    (unsigned long long)e->dir_id,
			    (unsigned long long)e->file_number,
			    (unsigned long long)rv.rec.size,
			    (unsigned long long)si.size);
		/*
		 * The allocated size: the data attribute's, or on sparse files
		 * the bytes allocated (F-REC-018); with stream snapshots the
		 * record keeps the size before the latest one (F-FEAT-064)
		 */
		alloc = si.sparse ? si.bytes : si.alloc_size;
		if (si.layers <= 1 && rv.rec.alloc_size != alloc)
			add(r, REFS_STRICT_ERR, "S4", "F-REC-018",
			    "file 0x%llx:0x%llx: record allocated size %llu, data %llu%s",
			    (unsigned long long)e->dir_id,
			    (unsigned long long)e->file_number,
			    (unsigned long long)rv.rec.alloc_size,
			    (unsigned long long)alloc,
			    si.sparse ? " (sparse: bytes allocated)" : "");
extents:
		own_extents(st, s, e);
		refs_stream_close(s);
	}
	own_named(st, &rv, e, !sys0);
	refs_recval_free(&rv);
}

/*
 * A directory's own record (its 0x10 row, F-NS-002): its pages, and its
 * named streams (a directory can hold them, F-STRM-002), own clusters too
 * (F-WR-035: every table inside a record)
 */
static void own_dir_record(struct strict *st, const struct refs_entry *e)
{
	struct refs_recval rv;
	int ret;

	ret = refs_ns_record(st->ns, e, &rv);
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-NS-002",
		    "directory 0x%llx: record not found (%d)",
		    (unsigned long long)e->dir_id, ret);
		s8_skip(st, "a directory record is unreadable");
		return;
	}
	own_named(st, &rv, e, true);
	refs_recval_free(&rv);
}

/*
 * S13: the counters (F-WR-025, F-WR-026, F-WR-039). The object table
 * rows of directories carry the directory's file number counter as their
 * 8-byte payload (F-OBJ-007, F-OBJ-008, F-OBJ-011); on 3.7 and 3.14 both
 * object table roots keep the last object ID given at +0x88.
 */
#define OBJ_PL_OFF		0x10
#define OBJ_PL_LEN		0x14
#define OBJ_ROOT_LAST_ID	0x88

static int dcount_row(void *ctx, const struct refs_row *row)
{
	struct strict *st = ctx;
	struct refs_object o;
	u32 off, len;

	if (refs_obj_parse(row, st->vol->vbr.clusters_per_page, &o) ||
	    row->val_len < OBJ_PL_LEN + 4)
		return 0;
	off = refs_le32(row->val + OBJ_PL_OFF);
	len = refs_le32(row->val + OBJ_PL_LEN);
	if (len != 8 || off > row->val_len || row->val_len - off < 8)
		return 0;
	if (st->ndc == st->dccap) {
		u32 cap = st->dccap ? 2 * st->dccap : 64;
		void *n = realloc(st->dc, (size_t)cap * sizeof(*st->dc));

		if (!n)
			return -ENOMEM;
		st->dc = n;
		st->dccap = cap;
	}
	st->dc[st->ndc].dir = o.id;
	st->dc[st->ndc].counter = refs_le64(row->val + off);
	st->ndc++;
	return 0;
}

static const struct dcount *dcount_of(const struct strict *st, u64 dir)
{
	u32 lo = 0, hi = st->ndc;

	while (lo < hi) {		/* the rows come in ID order */
		u32 mid = lo + (hi - lo) / 2;

		if (st->dc[mid].dir == dir)
			return &st->dc[mid];
		if (st->dc[mid].dir < dir)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

/* A file's number against its directory's counter (F-WR-026) */
static void check_file_number(struct strict *st, u64 dir, u64 num)
{
	const struct dcount *d = dcount_of(st, dir);
	bool ok;

	if (!d)
		return;
	/* 3.4: the next number; 3.7, 3.14: the last one given */
	ok = st->vol->vbr.minor == 4 ? num < d->counter : num <= d->counter;
	if (!ok)
		add(st->r, REFS_STRICT_ERR, "S13", "F-WR-026",
		    "file 0x%llx:0x%llx: number above the directory's counter 0x%llx",
		    (unsigned long long)dir, (unsigned long long)num,
		    (unsigned long long)d->counter);
}

static void load_counters(struct strict *st)
{
	struct refs_tree t;
	int ret;

	global_tree(st->vol, REFS_ROOT_OBJECT, &t);
	ret = refs_tree_iter(&t, dcount_row, st, NULL);
	st->r->counters = st->ndc;
	if (ret)
		add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-029",
		    "object table unreadable (%d)", ret);
}

/* After the names: the directories are known */
static void check_object_ids(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	static const int roots[2] = { REFS_ROOT_OBJECT, REFS_ROOT_OBJECT2 };
	u64 last[2] = {}, top = 0;
	u32 i;
	int k, ret;

	if (vol->vbr.minor == 4)	/* no counter on disk (F-WR-039) */
		return;
	for (k = 0; k < 2; k++) {
		const struct refs_global_root *g = &vol->ck.groots[roots[k]];
		struct refs_page *pg;

		ret = refs_page_read(&vol->pc, g->real ? NULL : &vol->cmap,
				     &vol->ck.roots[roots[k]], g->table_id,
				     REFS_PAGE_ROOT, &pg);
		if (ret) {
			add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-029",
			    "object table root %d unreadable (%d)", roots[k], ret);
			return;
		}
		if (pg->size >= OBJ_ROOT_LAST_ID + 8)
			last[k] = refs_le64(pg->data + OBJ_ROOT_LAST_ID);
		refs_page_put(pg);
	}
	st->r->last_id = last[0];
	if (last[0] != last[1])
		add(st->r, REFS_STRICT_ERR, "S13", "F-WR-039",
		    "the object table roots keep different last IDs (0x%llx, 0x%llx)",
		    (unsigned long long)last[0], (unsigned long long)last[1]);
	for (i = 0; i < st->ndirs; i++)
		if (st->dirs[i] > top)
			top = st->dirs[i];
	if (top >= 0x700 && last[0] < top)
		add(st->r, REFS_STRICT_ERR, "S13", "F-WR-039",
		    "last object ID 0x%llx is below directory 0x%llx",
		    (unsigned long long)last[0], (unsigned long long)top);
}

/*
 * The identity of a file is the 0x20 row that names it (F-NS-036), not its
 * record's +0x58: a record moved on 3.4 and upgraded by Server 2025 keeps
 * its first number there (F-REC-023), which another file of the directory
 * may really have. The directory's 0x20 rows of the name form (u64 0, u16
 * 0x0C, u16 name bytes, the name, F-NS-004) are collected, sorted by name,
 * and a sub-type 1 name takes the number of the row with its name.
 */
static int id_row(void *ctx, const struct refs_row *row)
{
	struct strict *st = ctx;
	u32 nb;

	if (row->key_len < 16 || refs_le16(row->key) != 0x20 ||
	    row->val_len < 12 || refs_le64(row->val) ||
	    refs_le16(row->val + 8) != 0x0C)
		return 0;
	nb = refs_le16(row->val + 10);
	if (nb > row->val_len - 12)
		return 0;
	if (st->nids == st->idcap) {
		u32 cap = st->idcap ? 2 * st->idcap : 256;
		void *n = realloc(st->ids, (size_t)cap * sizeof(*st->ids));

		if (!n)
			return -ENOMEM;
		st->ids = n;
		st->idcap = cap;
	}
	if (st->idnlen + nb > st->idncap) {
		u32 cap = st->idncap ? st->idncap : 4096;
		void *n;

		while (cap < st->idnlen + nb)
			cap *= 2;
		n = realloc(st->idnames, cap);
		if (!n)
			return -ENOMEM;
		st->idnames = n;
		st->idncap = cap;
	}
	if (nb)		/* an empty name: no buffer yet, nothing to copy */
		memcpy(st->idnames + st->idnlen, row->val + 12, nb);
	st->ids[st->nids].num = refs_le64(row->key + 8);
	st->ids[st->nids].off = st->idnlen;
	st->ids[st->nids].len = nb;
	st->idnlen += nb;
	st->nids++;
	return 0;
}

static int id_cmp(const u8 *names, const struct idrow *a, const u8 *bn,
		  u16 bl)
{
	u16 n = a->len < bl ? a->len : bl;
	int c = n ? memcmp(names + a->off, bn, n) : 0;

	return c ? c : (int)a->len - (int)bl;
}

static int id_sort(const void *x, const void *y, void *ctx)
{
	const struct idrow *b = y;
	const u8 *names = ctx;

	return id_cmp(names, x, names + b->off, b->len);
}

static void load_ids(struct strict *st, u64 dir)
{
	struct refs_object o;
	struct refs_tree t = { .pc = &st->vol->pc, .cmap = &st->vol->cmap };

	st->nids = 0;
	st->idnlen = 0;
	if (refs_obj_lookup(st->vol, dir, &o))
		return;
	t.root = &o.root;
	t.table_id = dir;
	t.cmp = refs_ns_key_cmp;
	t.cmp_ctx = st->ns->upcase;
	if (refs_tree_iter(&t, id_row, st, NULL)) {
		st->nids = 0;	/* the listing reports the damage */
		return;
	}
	if (st->nids > 1)	/* a directory without 0x20 rows has no array */
		qsort_r(st->ids, st->nids, sizeof(*st->ids), id_sort,
			st->idnames);
}

/*
 * The file number of a sub-type 1 name: its 0x20 row's, else +0x58
 * (@named false)
 */
static u64 name_number(const struct strict *st, const struct refs_entry *e,
		       bool *named)
{
	u32 lo = 0, hi = st->nids;

	*named = true;
	if (e->subtype != 1)
		return e->file_number;
	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		int c = id_cmp(st->idnames, &st->ids[mid], e->name,
			       2 * e->name_len);

		if (!c)
			return st->ids[mid].num;
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	*named = false;
	return e->file_number;
}

/*
 * F-WR-125 (Q-109): on a 3.4 volume upgraded to 3.7 or 3.14, Server 2022
 * gives a file moved into a folder the number of the file that last left
 * it, without a named 0x20 row of its own, and a later move of the other
 * file back home makes that number its named row: two records of the
 * folder with one number, Windows' own state (refsutil salvage and leak
 * clean). Not damage, but the moved-in file can no longer be opened by
 * its file ID there: a warning, and the second name its own identity (a
 * directory ID with bit 63 set, which no object ID has) so its record is
 * checked as well.
 */
static bool number_twice(struct strict *st, const struct refs_entry *e,
			 const struct file_ent *f, bool named, u64 num)
{
	const struct refs_vbr *v = &st->vol->vbr;

	if (!f->names || e->subtype != 1 || (named && !f->unnamed) ||
	    v->minor <= 4 || (v->flags & REFS_VBR_FLAG_LINKS))
		return false;
	add(st->r, REFS_STRICT_WARN, "S5", "F-WR-125",
	    "file 0x%llx:0x%llx: the number of two records, one without its own 0x20 row (Windows' state after a move into the folder, Q-109)",
	    (unsigned long long)e->dir_id, (unsigned long long)num);
	return true;
}

static int on_entry(void *ctx, const struct refs_entry *e)
{
	struct strict *st = ctx;
	struct file_ent *f;
	bool named;
	u64 num;

	if (++st->entries > NAMES_BUDGET)
		return -E2BIG;

	if (e->is_dir) {
		own_dir_record(st, e);
		return 0;
	}
	st->r->names++;
	if (e->rec_err) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-NS-008",
		    "name in directory 0x%llx: record unreadable (%d)",
		    (unsigned long long)e->dir_id, e->rec_err);
		return 0;
	}
	/* per file identity: the 0x20 row that names it (F-NS-036) */
	num = name_number(st, e, &named);
	f = file_slot(st, e->dir_id, num);
	if (f && number_twice(st, e, f, named, num))
		f = file_slot(st, e->dir_id | (1ULL << 63), num);
	if (!f)
		return -ENOMEM;
	if (!f->names++) {
		f->unnamed = !named;
		f->links = e->rec.link_count;
		st->r->files++;
		check_file_number(st, e->dir_id, num);
		check_file(st, e);
	}
	return 0;
}

/* Append; check_names() sorts and drops the duplicates before listing */
static int add_dir(struct strict *st, u64 id)
{
	if (st->ndirs == st->dcap) {
		u64 cap = st->dcap ? 2 * st->dcap : 256;
		void *p;

		if (cap > MAX_DIRS)
			return -E2BIG;
		p = realloc(st->dirs, cap * sizeof(*st->dirs));
		if (!p)
			return -ENOMEM;
		st->dirs = p;
		st->dcap = cap;
	}
	st->dirs[st->ndirs++] = id;
	return 0;
}

static int cmp_u64(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;

	return x < y ? -1 : x > y;
}

/* The parent-child table: one row per directory (F-WR-025) */
static int pc_row(void *ctx, const struct refs_row *row)
{
	struct strict *st = ctx;

	if (row->key_len < 32)
		return -REFS_EFSCORRUPTED;
	return add_dir(st, refs_le64(row->key + 24));
}

static void check_names(struct strict *st)
{
	struct refs_strict_report *r = st->r;
	struct refs_tree t;
	u64 i, n;
	int ret;

	ret = add_dir(st, REFS_NS_ROOT);
	global_tree(st->vol, REFS_ROOT_PARENT_CHILD, &t);
	if (!ret)
		ret = refs_tree_iter(&t, pc_row, st, NULL);
	if (ret) {
		add(r, REFS_STRICT_ERR, "S1", "F-WR-025",
		    "parent-child table unreadable (%d)", ret);
		return;
	}
	if (st->ndirs > 1)
		qsort(st->dirs, st->ndirs, sizeof(*st->dirs), cmp_u64);
	for (i = 0, n = 0; i < st->ndirs; i++)
		if (!n || st->dirs[n - 1] != st->dirs[i])
			st->dirs[n++] = st->dirs[i];
	st->ndirs = n;
	for (i = 0; i < st->ndirs; i++) {
		load_ids(st, st->dirs[i]);
		ret = refs_ns_list(st->ns, st->dirs[i], REFS_NS_INFO, on_entry,
				   st);
		r->dirs++;
		if (ret == -ENOMEM)
			return;
		if (ret == -E2BIG && st->entries > NAMES_BUDGET) {
			add(r, REFS_STRICT_ERR, "S1", "F-NS-002",
			    "more than %llu directory entries: the name checks stop",
			    (unsigned long long)NAMES_BUDGET);
			return;
		}
		if (ret)
			add(r, REFS_STRICT_ERR, "S1", "F-NS-002",
			    "directory 0x%llx cannot be listed (%d)",
			    (unsigned long long)st->dirs[i], ret);
	}
	for (i = 0; i < st->cap; i++) {
		const struct file_ent *f = &st->files[i];

		if (f->used && f->names != f->links)
			add(r, REFS_STRICT_ERR, "S5", "F-REC-024",
			    "file 0x%llx:0x%llx: link count %u, %u names",
			    (unsigned long long)f->dir,
			    (unsigned long long)f->num, f->links, f->names);
	}
}

/*
 * S17: object 0x530, the shared security descriptors (F-WR-044): every
 * row's hash is the one the version's Windows computes (with the 3.7
 * exception), key and value agree, and no descriptor is stored twice
 * (Windows' lookup would not find the second copy, so the volume would
 * hold the same descriptor under two rows).
 */
struct sdrow {
	u32 hash;
	u32 index;
	u32 len;
	u8 *sd;
};

struct sdtab {
	struct sdrow *r;
	u32 n, cap;
	int err;
};

static int sd_row(void *ctx, const struct refs_row *row)
{
	struct sdtab *t = ctx;
	struct sdrow *d;
	u32 rl;

	if (row->key_len != REFS_WSD_KEY_LEN ||
	    row->val_len < REFS_WSD_ROW_HDR + 20) {
		t->err = -REFS_EFSCORRUPTED;
		return 0;
	}
	rl = refs_le32(row->val + 8);
	if (rl < REFS_WSD_ROW_HDR + 20 || rl > row->val_len ||
	    refs_le32(row->key + 8) != refs_le32(row->val + 4) ||
	    refs_le32(row->key + 12) != refs_le32(row->val)) {
		t->err = -REFS_EFSCORRUPTED;
		return 0;
	}
	if (t->n == t->cap) {
		u32 cap = t->cap ? 2 * t->cap : 64;
		struct sdrow *nr = realloc(t->r, cap * sizeof(*nr));

		if (!nr)
			return -ENOMEM;
		t->r = nr;
		t->cap = cap;
	}
	d = &t->r[t->n];
	d->len = rl - REFS_WSD_ROW_HDR;
	d->sd = malloc(d->len);
	if (!d->sd)
		return -ENOMEM;
	memcpy(d->sd, row->val + REFS_WSD_ROW_HDR, d->len);
	d->hash = refs_le32(row->val);
	d->index = refs_le32(row->val + 4);
	t->n++;
	return 0;
}

static void check_sd(struct strict *st)
{
	struct refs_tree t = { .pc = &st->vol->pc, .cmap = &st->vol->cmap,
			       .table_id = 0x530, .cmp = refs_wsd_key_cmp };
	const struct refs_vbr *v = &st->vol->vbr;
	bool upgraded34 = v->minor > 4 && !(v->flags & REFS_VBR_FLAG_LINKS);
	/* 3.14 without flag 0x40 (F-VBR-023): a 3.7 volume upgraded */
	bool upgraded37 = v->minor == 14 && (v->flags & REFS_VBR_FLAG_LINKS) &&
			  !(v->flags & REFS_VBR_FLAG_CSUM_TYPE);
	struct sdtab tab = {};
	struct refs_object o;
	u32 i, j, h;
	int ret;

	ret = refs_obj_lookup(st->vol, 0x530, &o);
	if (ret) {
		add(st->r, REFS_STRICT_INFO, "S17", "F-WR-044",
		    "security descriptor table not checked (%d)", ret);
		return;
	}
	t.root = &o.root;
	ret = refs_tree_iter(&t, sd_row, &tab, NULL);
	if (!ret)
		ret = tab.err;
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S17", "F-WR-044",
		    "security descriptor table unreadable or malformed (%d)",
		    ret);
		goto out;
	}
	add(st->r, REFS_STRICT_INFO, "S17", "F-WR-044",
	    "%u security descriptor rows", tab.n);
	for (i = 0; i < tab.n; i++) {
		h = refs_wsd_hash_ver(tab.r[i].sd, tab.r[i].len,
				      st->vol->vbr.minor);
		/*
		 * a 3.4 volume upgraded to 3.7 or 3.14 (boot sector flag
		 * 0x20 clear, F-WR-125) keeps the rows 3.4 wrote, hashed
		 * with 3.4's rule (F-WR-044: 3.4 hashes the stored bytes);
		 * on 3.4 and 3.7 the rule follows the Windows that wrote
		 * the row (Windows 10 22H2 dedups on 3.4), so either rule
		 * is accepted there (F-WR-044, added 2026-12-08)
		 */
		if (h != tab.r[i].hash &&
		    (upgraded34 || v->minor == 4 || v->minor == 7) &&
		    refs_wsd_hash_ver(tab.r[i].sd, tab.r[i].len, 4) ==
		    tab.r[i].hash)
			h = tab.r[i].hash;
		if (h != tab.r[i].hash && v->minor == 4 &&
		    refs_wsd_hash_ver(tab.r[i].sd, tab.r[i].len, 7) ==
		    tab.r[i].hash)
			h = tab.r[i].hash;
		/*
		 * the upgrade to 3.14 leaves object 0x530 as 3.7 wrote it
		 * (F-WR-126 "Other tables"): a row of 3.7's rule stays
		 */
		if (h != tab.r[i].hash && upgraded37 &&
		    refs_wsd_hash_ver(tab.r[i].sd, tab.r[i].len, 7) ==
		    tab.r[i].hash)
			h = tab.r[i].hash;
		if (h != tab.r[i].hash)
			add(st->r, REFS_STRICT_ERR, "S17", "F-WR-044",
			    "descriptor row 0x%08x/%u: hash should be 0x%08x",
			    tab.r[i].hash, tab.r[i].index, h);
		for (j = 0; j < i; j++)
			if (tab.r[j].len == tab.r[i].len &&
			    !memcmp(tab.r[j].sd, tab.r[i].sd, tab.r[i].len))
				add(st->r, REFS_STRICT_ERR, "S17", "F-WR-044",
				    "descriptor rows 0x%08x/%u and 0x%08x/%u hold the same bytes",
				    tab.r[j].hash, tab.r[j].index,
				    tab.r[i].hash, tab.r[i].index);
	}
out:
	for (i = 0; i < tab.n; i++)
		free(tab.r[i].sd);
	free(tab.r);
}

/**
 * refs_strict_run() - run the strict checks on an open volume
 * @vol: the volume (read-only; its page observer is used meanwhile)
 * @r: the report, zeroed by the caller; release with refs_strict_free()
 *
 * Return: 0 when the checks ran (the findings say what was found),
 * -EOPNOTSUPP for a version refs_strict_supported() refuses, or -ENOMEM.
 */
int refs_strict_run(struct refs_volume *vol, struct refs_strict_report *r)
{
	struct strict st = { .vol = vol, .r = r };
	u32 i;
	int ret;

	if (!refs_strict_supported(vol))
		return -EOPNOTSUPP;
	st.nclusters = vol->vbr.clusters;
	st.owned = calloc((st.nclusters + 7) / 8, 1);
	if (!st.owned)
		return -ENOMEM;
	vol->pc.seen = page_seen;
	vol->pc.seen_ctx = &st;

	check_ckpt(&st);
	check_upgrade(&st);
	check_log(&st);
	check_log_blocks(&st);
	check_cont_roots(&st);
	check_obj_copies(&st);
	check_alloc_table(&st, REFS_ROOT_ALLOC_MEDIUM);
	check_alloc_table(&st, REFS_ROOT_ALLOC_CONTAINER);
	check_alloc_table(&st, REFS_ROOT_ALLOC_SMALL);
	strict_reserve(&st);
	ret = refs_ns_open(vol, &st.ns);
	if (ret == -ENOMEM)
		goto out;
	if (ret) {
		add(r, REFS_STRICT_ERR, "S1", "F-NS-002",
		    "the directory tree cannot be opened (%d)", ret);
	} else {
		load_counters(&st);
		check_names(&st);
		check_object_ids(&st);
	}
	check_sd(&st);
	if (ret)
		s8_skip(&st, "the directory tree cannot be opened");
	own_tables(&st);
	own_fixed(&st);
	/* the exact allocation holds after a clean dismount (F-WR-020) */
	if (!r->clean)
		add(r, REFS_STRICT_INFO, "S8", "F-WR-020",
		    "exact allocation not checked: no clean payload (the log may hold the rest)");
	else if (st.s8_off)
		add(r, REFS_STRICT_INFO, "S8", "F-WR-035",
		    "exact allocation not checked: %s", st.s8_why);
	else
		check_exact(&st);

	if (st.clock_over)
		add(r, REFS_STRICT_WARN, "S3", "F-BTREE-005",
		    "%llu page reads with a clock above the checkpoint's 0x%llx (first at cluster 0x%llx, highest 0x%llx)",
		    (unsigned long long)st.clock_over,
		    (unsigned long long)vol->ck.clock,
		    (unsigned long long)st.clock_first,
		    (unsigned long long)st.clock_max);

	ret = 0;
out:
	vol->pc.seen = NULL;
	vol->pc.seen_ctx = NULL;
	if (st.ns)
		refs_ns_close(st.ns);
	free(st.files);
	free(st.dirs);
	free(st.ids);
	free(st.idnames);
	free(st.dc);
	for (i = 0; i < st.nrows; i++)
		free((void *)st.rows[i].bm);
	free(st.rows);
	free(st.owned);
	return ret;
}

/**
 * refs_strict_free() - release a report's findings
 * @r: the report
 */
void refs_strict_free(struct refs_strict_report *r)
{
	free(r->f);
	memset(r, 0, sizeof(*r));
}
