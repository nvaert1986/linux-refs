// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_strict.c - the strict checker (spec 029 FR-009, plan part A).
 *
 * Windows mounts a volume with wrong record sizes, a wrong link count, a
 * stale second object table copy or a page clock above the checkpoint,
 * and says nothing (F-WR-015); the only check it really makes is the
 * mount (F-WR-014). These checks find what Windows lets through, on the
 * versions a 2.0 writer writes (3.4, 3.7, 3.14) and, from release 2.3, on
 * 3.1, 3.2 and 3.3 (spec 049: the rule table of F-WR-097, the version form
 * S18 and the per-file leaf pages S19). Each finding names the check of the
 * plan (S1 to S19) and the fact it rests on.
 *
 * Not yet: the counters of a container row from 3.7 on, where nothing keeps
 * them (F-WR-078).
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc_load.h"
#include "refs_btree.h"
#include "refs_cont.h"
#include "refs_crc.h"
#include "refs_ea.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_page.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "refs_upcase.h"
#include "refs_upgrade.h"
#include "refs_util.h"
#include "refs_wckpt.h"
#include "refs_wconv.h"
#include "refs_wsd.h"
#include "refs_wver.h"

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
#define ALLOC_NC		0x16	/* u16 clusters without file data (F-WR-139) */
#define ALLOC_NC_ALL		0xFFFF
#define FIXED_LOW		0x24	/* clusters 0 to 0x23 (F-WR-033) */

/* The table-specific area of a root page's index root (F-BTREE-025) */
#define IROOT_OFF		0x50	/* F-BTREE-014 */
#define IROOT_AREA		0x28
#define SUM_TOTAL		0x08	/* F-WR-018 */
#define SUM_FREE		0x10

/* Page header clock (F-BTREE-005) */
#define PAGE_CLOCK		0x10

/* Upgrade pending (F-VBR-031, F-WR-012) */
#define VBR_FLAG_UPGRADE	0x80

#define S4_ATTR_SPARSE	0x200	/* sparse file attribute */
#define S4_ATTR_ENC	0x4000	/* encrypted file attribute */
#define MAX_DIRS		0x400000	/* 4 Mi directories */

/* The system directory (F-WR-025: 0x600 -> 0x520) */
#define REFS_DIR_SYSTEM		0x520

struct file_ent {
	u64 dir;
	u64 num;
	u32 names;
	u32 links;
	u32 fix;	/* 1 + its entry in refs_strict_report.fix, or 0 */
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
	u16 nc;			/* its +0x16 */
	const u8 *bm;		/* the bitmap (a copy), @len bits */
};

/* A directory's file number counter, from its object row (F-WR-026) */
struct dcount {
	u64 dir;
	u64 counter;
};

struct strict {
	struct refs_volume *vol;
	const struct refs_strict_ver *ov;	/* 3.1 to 3.3: spec 049, else NULL */
	struct refs_ns *ns;
	struct refs_strict_report *r;
	u8 *owned;		/* one bit per cluster: a page, extent or fixed part */
	u8 *data;		/* one bit per cluster: file data (S9, +0x28) */
	u8 *meta;		/* one bit per cluster: a page or fixed part */
	bool area;		/* table 0x22 has the row of the area at 0x24 */
	u64 nclusters;
	bool s8_off;		/* something S8 cannot account for: skipped */
	bool upg_half;		/* a half-done refs-upgrade (S-UPG) */
	u32 old_files;		/* S18: records of an older version's form */
	u32 old_dirs;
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
	u8 *last_name;		/* the listing's last name, to compare the next */
	u16 last_units;
	int nocase;		/* the listed directory: 1, 0, or -1: not asked */
	u64 entries;		/* entries listed by check_names, against NAMES_BUDGET */
	u64 *leaves;		/* S19: the leaf pages of records, by first LCN */
	u32 nleaves;
	u32 lcap;
	u32 resv6;		/* table 0x21 rows of flags 0x6 (3.1 to 3.3) */
	u32 sys_seen;		/* S18: the system objects found */
	bool upg_pending;	/* 3.1 to 3.3 with VBR flag 0x80 */
};

/* Object 0x520: the folder of the system files */
#define S19_SYSDIR		0x520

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
	      !strcmp(check, "S7") || !strcmp(check, "S9") ||
	      !strcmp(check, "S13");
	if (sev == REFS_STRICT_ERR && !r->clean && lag)
		sev = REFS_STRICT_WARN;
	va_start(ap, fmt);
	refs_strict_vadd(r, sev, check, fact, fmt, ap);
	va_end(ap);
}

static void s8_skip(struct strict *st, const char *why);
static void s18_count_old(struct strict *st, const struct refs_recval *rv,
			  bool is_dir);
static void check_record(struct strict *st, const struct refs_recval *rv,
			 u64 dir, u64 num, bool is_dir);
static void check_dir_own(struct strict *st, u64 dir);
static void s18_object(struct strict *st, u64 id);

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

/* Mark a page or a fixed part: what file data must not name as well */
static void own_meta(struct strict *st, u64 lcn, u64 n)
{
	u64 i;

	own(st, lcn, n);
	if (!st->meta || lcn >= st->nclusters || n > st->nclusters - lcn)
		return;
	for (i = lcn; i < lcn + n; i++)
		st->meta[i / 8] |= 1 << (i % 8);
}

/* Mark file data clusters; own() has checked the range already */
static void own_data(struct strict *st, u64 lcn, u64 n)
{
	u64 i;

	if (!st->data || lcn >= st->nclusters || n > st->nclusters - lcn)
		return;
	for (i = lcn; i < lcn + n; i++)
		st->data[i / 8] |= 1 << (i % 8);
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
 * Return: true on ReFS 3.4, 3.7 and 3.14 (the 2.0 versions, plan-2.x),
 * 3.1, 3.2, 3.3 (spec 049 FR-001) and 1.1, 1.2 (spec 057, F-WR-102); the
 * others follow with their writer.
 */
bool refs_strict_supported(const struct refs_volume *vol)
{
	if (vol->vbr.v1x)
		return vol->vbr.major == REFS_MAJOR_V1X &&
		       (vol->vbr.minor == REFS_MINOR_V11 ||
			vol->vbr.minor == REFS_MINOR_V12);
	if (vol->vbr.major != REFS_MAJOR)
		return false;
	return refs_strict_ver_get(vol->vbr.minor) || vol->vbr.minor == 4 ||
	       vol->vbr.minor == 7 || vol->vbr.minor == 14;
}

/* S3: every page read, its clock against the checkpoint's (F-BTREE-005) */
static bool skipped(const struct strict *st, u64 table_id)
{
	u32 i;

	for (i = 0; i < st->r->skip.n; i++)
		if (st->r->skip.id[i] == table_id)
			return true;
	return false;
}

static void page_seen(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct strict *st = ctx;
	u64 clock;
	u32 i;

	st->r->pages++;
	if (skipped(st, pg->table_id))
		return;
	for (i = 0; i < nlcns; i++)
		own_meta(st, lcns[i], 1);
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

/*
 * S10, F-CKPT-052: a 3.14 checkpoint in Server 2025's layout (self offset
 * 0xE8) or in Windows 11's exactly as the facts give it (self offset 0xE0,
 * root offset array at +0xA8, payload 0x380, extra area at +0xA4's 0x3A8
 * with flag 0x2000; refs_wckpt_w11_layout()); both copies, each by its
 * own version. Another layout is a warning: no Windows writer the facts
 * name makes it.
 */
#define CK_SELF_314		0xE8

static void check_ckpt_layout(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	u32 self;
	u8 *b;
	int i;

	if (vol->vbr.minor != 14)
		return;
	b = malloc(vol->vbr.cluster_size);
	if (!b)
		return;
	for (i = 0; i < 2; i++) {
		if (refs_read_cluster(vol->dev, &vol->vbr, vol->sb.ckpt_lcn[i], b) ||
		    refs_le16(b + REFS_CKPT_MINOR_OFF) != 14)
			continue;
		self = refs_le32(b + REFS_CKPT_SELF_REF_OFF);
		if (self == CK_SELF_314 ||
		    refs_wckpt_w11_layout(b, vol->vbr.cluster_size))
			continue;
		add(st->r, REFS_STRICT_WARN, "S10", "F-CKPT-052",
		    "checkpoint at cluster 0x%llx: a 3.14 layout neither Server 2025's (self offset 0xE8) nor Windows 11's (0xE0, root offsets at +0xA8): self offset 0x%x, root list +0x94 0x%x",
		    (unsigned long long)vol->sb.ckpt_lcn[i], self,
		    refs_le32(b + REFS_CKPT_ROOT_LIST_OFF));
	}
	free(b);
}

/* S10, S12: the checkpoint payload and the VBR (F-WR-006, F-WR-012) */
static void check_ckpt(struct strict *st)
{
	const struct refs_ckpt *ck = &st->vol->ck;

	check_ckpt_layout(st);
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

	/* spec 048: the steps from 3.1 to 3.3 also end on 3.4 */
	if (minor != 4 && minor != 7 && minor != 14)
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
	if (c.state == REFS_UPG_HALF_VBR || c.state == REFS_UPG_HALF_CK ||
	    c.state == REFS_UPG_HALF_BAK)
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
 *
 * The record header form (F-LOG-004): payload offset 0x38 with +0x34 = 0,
 * or 0x40 with +0x34 = 1 (3 with a MAC). Windows writes the 0x38 form on
 * 3.1 to 3.7, and Windows 11 24H2 on 3.14 too, also over a log another
 * writer made in the 0x40 form; Server 2025 writes 0x40. Entries of
 * earlier generations keep the form they were written in, so the form is
 * judged on the control blocks and on the entries of the current
 * generation only: one form throughout is valid, two forms or another
 * pair are an error. The 0x38 form on 3.14 is a warning, with checkpoint
 * flag 0x2000 or without it (F-WR-125 "Q-110 (4)" corrected 2026-12-14,
 * "Q-119 (b)"): Windows 11 writes it on its own upgrades and on Server
 * 2025's volumes, and Server 2025 replaces it at its next read-write
 * mount with event 138, without losing data after a clean dismount.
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

/* The form of a record header (F-LOG-004), enum refs_log_form */
static enum refs_log_form rec_form(const u8 *b)
{
	u32 poff = refs_le32(b + LOGB_REC + 0x28);
	u32 form = refs_le32(b + LOGB_REC + 0x34);

	if (poff == 0x38 && !form)
		return REFS_LOG_FORM_38;
	if (poff == 0x40 && (form == 1 || form == 3))
		return REFS_LOG_FORM_40;
	return REFS_LOG_FORM_OTHER;
}

static const char *const form_name[] = {
	[REFS_LOG_FORM_38] = "0x38",
	[REFS_LOG_FORM_40] = "0x40",
	[REFS_LOG_FORM_OTHER] = "another",
};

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
	 * 0x38 on 3.14 is Windows 11's form (F-LOG-004, 2026-12-12): the form
	 * is judged with the current generation (check_log_blocks())
	 */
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

/*
 * One control block: the rules of ctl_rule(), then its sequence and its
 * form. Return: the form of a block that passes ctl_rule(), -1 else.
 */
static int ctl_block(struct strict *st, const struct refs_log_info *li,
		     int i, const u8 *b)
{
	const char *bad = ctl_rule(st, li, b);
	enum refs_log_form f;
	u64 seq;

	if (bad) {
		add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-003",
		    "log control block %d (cluster 0x%llx): %s (Windows mounts without the log)",
		    i, (unsigned long long)li->control[i], bad);
		return -1;
	}
	seq = refs_le64(b + LOGB_REC + refs_le32(b + LOGB_REC + 0x28));
	if ((seq & 1) != !i)
		add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-009",
		    "log control block %d holds sequence 0x%llx: odd ones go to the first block",
		    i, (unsigned long long)seq);
	/* no read path checks +0x34 (F-LOG-004): no "without the log" here */
	f = rec_form(b);
	if (f == REFS_LOG_FORM_OTHER) {
		add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-004",
		    "log control block %d (cluster 0x%llx): record header form +0x34 = %u with payload offset 0x%x (0 goes with 0x38, 1 or 3 with 0x40)",
		    i, (unsigned long long)li->control[i],
		    refs_le32(b + LOGB_REC + 0x34),
		    refs_le32(b + LOGB_REC + 0x28));
		return f;
	}
	/*
	 * 3.1 to 3.3: Server 2016, 1703 and 1709 write the 0x38 form at
	 * format and at every mount (F-LOG-004, C-3); 0x40 is Server 2025's
	 * new log
	 */
	if (st->ov && f != REFS_LOG_FORM_38)
		add(st->r, REFS_STRICT_WARN, "S15", "F-LOG-004",
		    "log control block %d (cluster 0x%llx): payload offset 0x40 on 3.%u, where Server 2016, 1703 and 1709 write 0x38",
		    i, (unsigned long long)li->control[i], st->ov->minor);
	else if (st->upg_half && st->vol->vbr.minor == 14 &&
		 f == REFS_LOG_FORM_38)
		add(st->r, REFS_STRICT_WARN, "S15", "F-WR-126",
		    "log control block %d (cluster 0x%llx): payload offset 0x38, the old log of a half-done refs-upgrade (the second run writes the new one)",
		    i, (unsigned long long)li->control[i]);
	return f;
}

/*
 * The form of the control blocks and of the current generation's entries
 * (F-LOG-004): one form throughout. @f: the two blocks' forms (-1 for a
 * block that failed). A half-done refs-upgrade may hold both (it writes
 * the new log's blocks one by one): a warning there.
 */
static void gen_forms(struct strict *st, const struct refs_log_info *li,
		      const int f[2])
{
	enum refs_strict_sev sev = st->upg_half ? REFS_STRICT_WARN :
						  REFS_STRICT_ERR;
	const u64 *n = li->gen_form;
	int cf = f[0] >= 0 ? f[0] : f[1];

	/* a block of another pair is reported by ctl_block() */
	if (f[0] == REFS_LOG_FORM_OTHER || f[1] == REFS_LOG_FORM_OTHER)
		return;
	if (f[0] >= 0 && f[1] >= 0 && f[0] != f[1]) {
		add(st->r, sev, "S15", "F-LOG-004",
		    "log control blocks in two forms: block 0 %s, block 1 %s",
		    form_name[f[0]], form_name[f[1]]);
		return;
	}
	if (cf < 0 || !li->have_ctl)
		return;
	if (n[REFS_LOG_FORM_OTHER])
		add(st->r, sev, "S15", "F-LOG-004",
		    "%llu log entries of the current generation %u with a record header form other than 0x38/0 and 0x40/1",
		    (unsigned long long)n[REFS_LOG_FORM_OTHER], li->generation);
	if (n[cf == REFS_LOG_FORM_38 ? REFS_LOG_FORM_40 : REFS_LOG_FORM_38])
		add(st->r, sev, "S15", "F-LOG-004",
		    "the current log generation %u mixes the forms: control blocks %s, %llu entries 0x38, %llu entries 0x40",
		    li->generation, form_name[cf],
		    (unsigned long long)n[REFS_LOG_FORM_38],
		    (unsigned long long)n[REFS_LOG_FORM_40]);
	else if (st->vol->vbr.minor == 14 && cf == REFS_LOG_FORM_38 &&
		 !st->upg_half)
		add(st->r, REFS_STRICT_WARN, "S15", "F-LOG-004",
		    "the log of generation %u is in the 0x38 form on 3.14 (%llu entries): Windows 11 writes it, Server 2025 replaces it at its next read-write mount and logs event 138",
		    li->generation, (unsigned long long)n[REFS_LOG_FORM_38]);
}

static int no_rec(void *ctx, const struct refs_log_rec *rec)
{
	return 0;
}

static void check_log_blocks(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	struct refs_log_info li;
	int f[2] = { -1, -1 };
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
		f[i] = ctl_block(st, &li, i, b);
	}
	free(b);
	/* the entries of the log: +0x04 the volume signature, and the form */
	if (refs_log_walk(vol, &li, true, no_rec, NULL))
		return;
	if (li.sig_bad)
		add(st->r, REFS_STRICT_ERR, "S15", "F-LOG-003",
		    "%llu log entries without the volume signature at +0x04",
		    (unsigned long long)li.sig_bad);
	if (st->r->log_area && li.have_ctl && refs_log_gen_scan(vol, &li))
		add(st->r, REFS_STRICT_INFO, "S15", "F-LOG-004",
		    "the log area could not be read: the form of the current generation's entries is judged on the chain from the checkpoint");
	gen_forms(st, &li, f);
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
/* 3.1 to 3.3 (F-WR-130 "Root data block"): the words of the block */
#define CONT_BLOCK_TOP		0x08
#define CONT_BLOCK_TOP_4K	0x7FFFFFFFFF00ULL
#define CONT_BLOCK_TOP_64K	0x7FFFFFFFFFF00ULL
#define CONT_BLOCK_RESV		0x10	/* format reservations x C */
#define CONT_BLOCK_FLAGS	0x28

/* The words of the block on 3.1 to 3.3, but +0x10 (s16_reserve()) */
static void cont_block_old(struct strict *st, int root, const u8 *b)
{
	u64 top = st->vol->vbr.cluster_size == 4096 ? CONT_BLOCK_TOP_4K :
		  CONT_BLOCK_TOP_64K;
	u32 o;

	if (refs_le64(b + CONT_BLOCK_TOP) != top)
		add(st->r, REFS_STRICT_WARN, "S16", "F-WR-130",
		    "container table root %d: block +0x08 0x%llx, 3.%u writes 0x%llx",
		    root, (unsigned long long)refs_le64(b + CONT_BLOCK_TOP),
		    st->ov->minor, (unsigned long long)top);
	if (refs_le64(b + CONT_BLOCK_FLAGS) != st->ov->cont_flags)
		add(st->r, REFS_STRICT_WARN, "S16", "F-WR-130",
		    "container table root %d: flags word 0x%llx, 3.%u writes 0x%llx",
		    root, (unsigned long long)refs_le64(b + CONT_BLOCK_FLAGS),
		    st->ov->minor, (unsigned long long)st->ov->cont_flags);
	for (o = 0x18; o < CONT_BLOCK_LEN; o += 8)
		if (o != CONT_BLOCK_FLAGS && refs_le64(b + o))
			add(st->r, REFS_STRICT_WARN, "S16", "F-WR-130",
			    "container table root %d: block +0x%x 0x%llx, 0 on 3.%u",
			    root, o, (unsigned long long)refs_le64(b + o),
			    st->ov->minor);
}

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
		if (st->ov)
			cont_block_old(st, idx[i], pg[i]->data + CONT_BLOCK_OFF);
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
		if (skipped(st, t.table_id))
			return;
		ret = refs_tree_iter(&t, hash_row, &w[i], NULL);
		if (ret) {
			add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-029",
			    "object table copy %d unreadable (%d)", roots[i], ret);
			refs_strict_at(st->r, &(struct refs_strict_place){
				.cls = REFS_CLS_OBJTAB, .obj = roots[i] });
			return;
		}
	}
	if (w[0].rows != w[1].rows || w[0].hash != w[1].hash) {
		add(st->r, REFS_STRICT_ERR, "S2", "F-WR-015",
		    "the object table copies differ (%llu and %llu rows)",
		    (unsigned long long)w[0].rows,
		    (unsigned long long)w[1].rows);
		refs_strict_at(st->r, &(struct refs_strict_place){
			.cls = REFS_CLS_OBJTAB, .obj = REFS_ROOT_OBJECT2,
			.have = w[1].rows, .want = w[0].rows });
	}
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
	u32 seps;		/* separators seen */
	u32 bad_seps;		/* of these with a wrong form or below their row */
	u64 first_bad;
	/* the separators whose pages are being walked, the root's first */
	u64 sep[REFS_MAX_DEPTH];
	u32 nsep;
};

/*
 * The pages left of the separators below @next are done: none of them may lie
 * below the last block of the rows so far
 */
static void sep_close(struct alloc_walk *a, u64 next)
{
	while (a->nsep && a->sep[a->nsep - 1] < next) {
		u64 sep = a->sep[--a->nsep];

		if (a->next && a->next - 1 > sep && !a->bad_seps++)
			a->first_bad = sep;
	}
}

/*
 * A separator of an allocator table is (last block, 1) with the last block of
 * the page left of it or a later one, below the next row. Windows takes the
 * first word as the page's limit: Server 2025 did not mount volumes again
 * that had a copy of the last row's key there (the writer up to
 * 2.0.0-beta6). The rows below the separator come after this call; the next
 * row at or above it ends its page (alloc_row()).
 */
static int sep_row(void *ctx, const struct refs_row *row)
{
	struct alloc_walk *a = ctx;

	a->seps++;
	if (row->key_len < 16)
		return 0;
	if (refs_le64(row->key + 8) != 1) {
		if (!a->bad_seps++)
			a->first_bad = refs_le64(row->key);
		return 0;
	}
	sep_close(a, refs_le64(row->key));
	if (a->nsep < REFS_MAX_DEPTH)
		a->sep[a->nsep++] = refs_le64(row->key);
	return 0;
}

static u64 popcount_bits(const u8 *p, u64 nbits)
{
	u64 n = 0, i;

	for (i = 0; i < nbits / 8; i++)
		n += __builtin_popcount(p[i]);
	if (nbits % 8)
		n += __builtin_popcount(p[i] & ((1u << (nbits % 8)) - 1));
	return n;
}

/*
 * S6 on 3.1 to 3.3 (F-WR-130 "Padding", C-4): the first row of table 0x22
 * has its unused bits set up to the end of the u32, every other bitmap row
 * clear padding bits, and the bytes after them are 0
 */
static void s6_padding(struct strict *st, u64 table, u64 start, u64 len,
		       const struct refs_row *row)
{
	const u8 *bm = row->val + ALLOC_BITMAP;
	u64 nbits = (u64)(row->val_len - ALLOC_BITMAP) * 8, i;
	u64 to = table == 0x22 && start == FIXED_LOW ? (len + 31) / 32 * 32 :
		 len;

	for (i = len; i < nbits; i++) {
		bool want = i < to;

		if (bit(bm, i) != want)
			break;
	}
	if (i < nbits)
		add(st->r, REFS_STRICT_WARN, "S6", "F-WR-130",
		    "table 0x%llx: row 0x%llx: bitmap padding bit %llu is %s (3.%u: %s)",
		    (unsigned long long)table, (unsigned long long)start,
		    (unsigned long long)(i - len), bit(bm, i) ? "set" : "clear",
		    st->ov->minor, to > len ?
		    "set to the end of the u32, then clear" : "clear");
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
		a->nc = refs_le16(row->val + ALLOC_NC);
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
	sep_close(a, start);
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
		if (cnt != free) {
			add(r, REFS_STRICT_ERR, "S6", "F-WR-016",
			    "table 0x%llx: row 0x%llx: free count %u, bitmap %llu",
			    (unsigned long long)a->table,
			    (unsigned long long)start, cnt,
			    (unsigned long long)free);
			refs_strict_at(r, &(struct refs_strict_place){
				.cls = REFS_CLS_COUNT, .obj = a->table, .lcn = start,
				.len = len, .have = cnt, .want = free });
		}
		if (kind != ALLOC_KIND_BITMAP && set)
			add(r, REFS_STRICT_WARN, "S6", "F-WR-016",
			    "table 0x%llx: row 0x%llx: kind %u with clusters marked",
			    (unsigned long long)a->table,
			    (unsigned long long)start, kind);
		if (a->st->ov)
			s6_padding(a->st, a->table, start, len, row);
	} else if (kind == ALLOC_KIND_RESV6 && !row->val[ALLOC_BMOFF] &&
		   a->table == 0x21 &&
		   (a->st->vol->vbr.flags == VBR_FROM31 || a->st->ov ||
		    a->st->upg_pending || a->st->vol->vbr.minor == 4)) {
		/*
		 * also native 3.1 to 3.3: the reservations (F-WR-130); and
		 * 3.4 after Server 2019's step from 3.3, which keeps the
		 * source's reserved container as it is (F-WR-126)
		 */
		if (a->st->ov)
			a->st->resv6++;
		if (cnt != len && !(len > ALLOC_FREE_MAX && cnt == ALLOC_FREE_MAX)) {
			add(r, REFS_STRICT_ERR, "S6", "F-WR-125",
			    "table 0x21: row 0x%llx of flags 0x6: free count %u of 0x%llx (all free)",
			    (unsigned long long)start, cnt,
			    (unsigned long long)len);
			refs_strict_at(r, &(struct refs_strict_place){
				.cls = REFS_CLS_COUNT, .obj = a->table, .lcn = start,
				.len = len, .have = cnt,
				.want = len > ALLOC_FREE_MAX ? ALLOC_FREE_MAX : len });
		}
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
 * +0x16 of table 0x21 on a volume an older refs-upgrade brought from 3.4: a
 * warning, no reader uses it
 */
static void strict_nc(struct strict *st, const struct refs_alloc *al)
{
	if (al->nc.failed)
		add(st->r, REFS_STRICT_WARN, "S6", "F-WR-016",
		    "table 0x21: counts of metadata clusters are wrong and cannot be counted again (written by refs-upgrade 2.0.0-beta3 to beta6; harmless for reading, writing is refused)");
	else if (al->nc.n)
		add(st->r, REFS_STRICT_WARN, "S6", "F-WR-016",
		    "table 0x21: wrong count of metadata clusters in %u rows, the first at 0x%llx: %u, counted %u (written by refs-upgrade 2.0.0-beta3 to beta6; harmless for reading, corrected as Linux changes the volume)",
		    al->nc.n, (unsigned long long)al->nc.r[0].start,
		    al->nc.r[0].disk, al->nc.r[0].nc);
}

/*
 * Total Reserved (F-WR-096) as the writer computes it (refs_alloc_reserve()),
 * so a test can compare it before and after a fill (spec 038 T018: the
 * writer never takes from it). Versions the writer does not know: not shown.
 */
static void strict_reserve(struct strict *st)
{
	struct refs_alloc *al;

	if (!refs_strict_supported(st->vol))
		return;
	al = calloc(1, sizeof(*al));
	if (!al)
		return;
	if (!refs_alloc_open(st->vol, NULL, al)) {
		st->r->have_reserve = !refs_alloc_reserve(al, &st->r->reserve);
		strict_nc(st, al);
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
	t.sep = sep_row;
	t.sep_ctx = &a;
	ret = refs_tree_iter(&t, alloc_row, &a, NULL);
	st->r->alloc_rows += a.rows;
	if (a.bad_seps) {
		add(st->r, REFS_STRICT_ERR, "S6", "F-WR-141",
		    "table 0x%llx: %u of %u separators do not name the last cluster of their page, the first at 0x%llx (written by 2.0.0-beta2 to beta7; Server 2025 can fail to mount the volume after a change; corrected when Linux writes to the volume)",
		    (unsigned long long)a.table, a.bad_seps, a.seps,
		    (unsigned long long)a.first_bad);
		refs_strict_at(st->r, &(struct refs_strict_place){
			.cls = REFS_CLS_SEP, .obj = a.table,
			.lcn = a.first_bad });
	}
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
	if (free != a.free) {
		add(st->r, REFS_STRICT_ERR, "S7", "F-WR-018",
		    "table 0x%llx: root says %llu free clusters, its rows %llu",
		    (unsigned long long)a.table, (unsigned long long)free,
		    (unsigned long long)a.free);
		refs_strict_at(st->r, &(struct refs_strict_place){
			.cls = REFS_CLS_COUNT, .obj = a.table, .num = SUM_FREE,
			.have = free, .want = a.free });
	}
	if (root == REFS_ROOT_ALLOC_MEDIUM) {
		st->r->alloc_free = a.free;
		if (total != vol->vbr.clusters) {
			add(st->r, REFS_STRICT_ERR, "S7", "F-WR-018",
			    "table 0x21: root says %llu clusters, the volume has %llu",
			    (unsigned long long)total,
			    (unsigned long long)vol->vbr.clusters);
			refs_strict_at(st->r, &(struct refs_strict_place){
				.cls = REFS_CLS_COUNT, .obj = a.table, .num = SUM_TOTAL,
				.have = total, .want = vol->vbr.clusters });
		}
		/*
		 * 3.7, 3.14: rows for the whole volume (F-WR-017); the tables
		 * are of the checkpoint's version (a half-done refs-upgrade
		 * has the source's under the target's VBR)
		 */
		if (vol->ck.minor >= 7 &&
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
		refs_strict_at(st->r, &(struct refs_strict_place){
			.cls = REFS_CLS_COUNT, .obj = a.table, .num = SUM_TOTAL,
			.have = total, .want = a.covered });
	}
}

/*
 * S8: what owns clusters (F-WR-035). Extent rows by their flags: written
 * (0x50, 0xD0, 0x150), unwritten (0x40), zeroed with the old digests
 * (0xC0, F-WR-135; the digests are not checked) and a weak copy (0x450)
 * own their clusters; tombstones (0x48, 0x58) and a row that maps no data (0x60) do
 * not. A 0x58 row names another layer's clusters, which that layer's row
 * owns, or own clusters its truncate or zeroing freed (F-FEAT-073 S-3
 * (b), Windows on 3.7). The encrypted rows of an EFS file own theirs as
 * written data (0x850, F-FEAT-039 (e); 0x8D0 with integrity, F-FEAT-072
 * F-3) and their unwritten rows as 0x40 does (0x840, F-FEAT-072 F-13).
 * Clusters named twice count once.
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
	case 0x50: case 0xD0: case 0x150: case 0x40: case 0x450:
	case 0x850: case 0x8D0: case 0x840: case 0xC0:
		break;
	case 0x48: case 0x58: case 0x60:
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
		own_data(st, lcn, got);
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
	/* extents only: an encrypted file's marks too (F-FEAT-072 F-5) */
	ret = refs_stream_open_rec(n->st->vol, n->rv, REFS_S_NAMED_EXT,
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

/*
 * S18: the data stream table's schema is the version's (F-V31-007,
 * F-V32-005); other attributes are only read (their pages are owned)
 */
static int rec_attr(void *ctx, const struct refs_attr *a)
{
	const struct named_own *n = ctx;
	struct refs_iroot ir;
	u32 want;

	if (!n->st->ov || n->e->is_dir || a->type != 0x80 ||
	    refs_iroot_parse(a->val, a->len, &ir))
		return 0;
	want = n->st->ov->stream_schema;
	if ((ir.schema == REFS_SCHEMA_STREAM_120 ||
	     ir.schema == REFS_SCHEMA_STREAM_1A0 ||
	     ir.schema == REFS_SCHEMA_STREAM_200) && ir.schema != want)
		add(n->st->r, REFS_STRICT_ERR, "S18", "F-V31-007",
		    "file 0x%llx:0x%llx: data stream table schema 0x%x, 3.%u writes 0x%x",
		    (unsigned long long)n->e->dir_id,
		    (unsigned long long)n->e->file_number, ir.schema,
		    n->st->ov->minor, want);
	return 0;
}

static void own_named(struct strict *st, const struct refs_recval *rv,
		      const struct refs_entry *e, bool streams)
{
	struct named_own n = { st, rv, e };
	int ret;

	/* the record's own pages (a record of more than one page) */
	if (refs_attr_iter(st->vol, rv, rec_attr, &n))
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

/**
 * refs_strict_new_fix() - note a wrong field for a repair
 * @r: the report, @r->keep set
 * @in: the field, without a key
 * @klen: bytes of the key, zeroed, for the caller to fill
 *
 * Return: the entry, valid until the next one; NULL without memory.
 */
struct refs_strict_fix *refs_strict_new_fix(struct refs_strict_report *r,
					    const struct refs_strict_fix *in,
					    u16 klen)
{
	struct refs_strict_fix *f;

	if (r->nfix == r->cfix) {
		u32 cap = r->cfix ? 2 * r->cfix : 64;
		void *n = realloc(r->fix, cap * sizeof(*r->fix));

		if (!n)
			return NULL;
		r->fix = n;
		r->cfix = cap;
	}
	f = &r->fix[r->nfix];
	*f = *in;
	f->klen = klen;
	f->key = klen ? calloc(klen, 1) : NULL;
	if (klen && !f->key)
		return NULL;
	r->nfix++;
	return f;
}

/**
 * refs_strict_new_run() - note clusters the allocator is wrong about
 * @r: the report, @r->keep set
 * @run: the run
 *
 * Return: 0 or -ENOMEM.
 */
int refs_strict_new_run(struct refs_strict_report *r,
			const struct refs_strict_run *run)
{
	if (r->nruns == r->cruns) {
		u32 cap = r->cruns ? 2 * r->cruns : 64;
		void *n = realloc(r->runs, cap * sizeof(*r->runs));

		if (!n)
			return -ENOMEM;
		r->runs = n;
		r->cruns = cap;
	}
	r->runs[r->nruns++] = *run;
	return 0;
}

/* As refs_strict_new_fix() with @keep; without memory the check is not exact */
static struct refs_strict_fix *new_fix(struct strict *st,
				       const struct refs_strict_fix *in,
				       u16 klen)
{
	struct refs_strict_fix *f;

	if (!st->r->keep)
		return NULL;
	f = refs_strict_new_fix(st->r, in, klen);
	if (!f)
		s8_skip(st, "out of memory");
	return f;
}

/* The row count of a table: @id an object, or 0 and the root @i */
static void keep_rows(struct strict *st, u64 id, u32 i, u64 have, u64 want)
{
	refs_strict_at(st->r, &(struct refs_strict_place){
		.cls = REFS_CLS_ROWS, .obj = id, .num = i, .have = have,
		.want = want });
	new_fix(st, &(struct refs_strict_fix){ .cls = REFS_CLS_ROWS, .dir = id,
		.at = i, .want = want }, 0);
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
	struct refs_strict_place at = { .obj = o->id };
	struct refs_tree_info ti;

	if (skipped(st, o->id))
		return 0;
	if (st->ov)
		s18_object(st, o->id);
	if (refs_tree_iter(&t, row_none, NULL, &ti)) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-OBJ-005",
		    "table of object 0x%llx unreadable",
		    (unsigned long long)o->id);
		if (o->id == 0x500 || o->id == 0x501)
			at.cls = REFS_CLS_SYSTWIN;
		else if (o->id == 0x7 || o->id == 0x8)
			at.cls = REFS_CLS_UPCASE;
		refs_strict_at(st->r, &at);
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
		keep_rows(st, o->id, 0, ti.root_rows, ti.rows);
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
		if (skipped(st, t.table_id))
			continue;
		if (refs_tree_iter(&t, row_none, NULL, &ti)) {
			add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-029",
			    "global table %d unreadable", i);
			if (i == REFS_ROOT_OBJECT || i == REFS_ROOT_OBJECT2)
				refs_strict_at(st->r, &(struct refs_strict_place){
					.cls = REFS_CLS_OBJTAB, .obj = i });
			if (i == REFS_ROOT_INTEGRITY)
				refs_strict_at(st->r, &(struct refs_strict_place){
					.cls = REFS_CLS_INTEG, .obj = i });
			s8_skip(st, "a table is unreadable");
		} else if (st->ov && i == REFS_ROOT_INTEGRITY) {
			/*
			 * S18: an upper bound on 3.1 (F-V31-014), exact on
			 * 3.2 and 3.3 (F-V32-006)
			 */
			if (ti.root_rows < ti.rows ||
			    (!st->ov->root11_upper && ti.root_rows != ti.rows)) {
				add(st->r, REFS_STRICT_ERR, "S18",
				    st->ov->root11_upper ? "F-V31-014" :
				    "F-V32-006",
				    "global table 11: row count %llu for %llu rows",
				    (unsigned long long)ti.root_rows,
				    (unsigned long long)ti.rows);
				keep_rows(st, 0, i, ti.root_rows, ti.rows);
			}
		} else if (ti.rows > ti.root_rows) {
			/* above them is Windows' own (F-BTREE-024, F-V31-014) */
			add(st->r, REFS_STRICT_WARN, "S1", "F-BTREE-024",
			    "global table %d: row count %llu for %llu rows", i,
			    (unsigned long long)ti.root_rows,
			    (unsigned long long)ti.rows);
			keep_rows(st, 0, i, ti.root_rows, ti.rows);
		}
	}
	if (refs_obj_iter(vol, own_object, st))
		s8_skip(st, "the object table is unreadable");
}

/* The fixed set (F-WR-033), every part from the volume's own fields */
#define CTL_RUN_BYTES		16384	/* the control block run (H beyond 4/64 KiB) */

static void own_fixed(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	u32 cs = vol->vbr.cluster_size, i;
	struct refs_log_info li;
	u64 run;

	own_meta(st, 0, FIXED_LOW);
	for (i = 0; i < st->nrows; i++)
		if (st->rows[i].table == 0x22 && st->rows[i].start == FIXED_LOW) {
			own_meta(st, FIXED_LOW, st->rows[i].len);
			st->area = true;
		}
	for (i = 0; i < REFS_SUPB_CKPT_COUNT; i++)
		own_meta(st, vol->sb.ckpt_lcn[i], vol->vbr.clusters_per_page);
	if (refs_log_find(vol, &li)) {
		s8_skip(st, "the log is not found");
		return;
	}
	run = CTL_RUN_BYTES / cs ? CTL_RUN_BYTES / cs : 1;
	own_meta(st, li.control[0], run);
	own_meta(st, li.control[1], 1);
	own_meta(st, st->nclusters - 4, 4);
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

/* Keep a run for a repair; without memory the check is not exact */
static void keep_one(struct strict *st, u64 lcn, u64 len,
		     enum refs_strict_cls cls)
{
	const struct refs_strict_run run = {
		.lcn = lcn, .len = len, .cls = cls,
	};

	if (refs_strict_new_run(st->r, &run))
		st->r->exact = false;
}

static void keep_run(struct strict *st, const struct mismatch *m)
{
	keep_one(st, m->start, m->len, m->owned ? REFS_CLS_INUSE :
		 upgrade_slot(st, m) ? REFS_CLS_NONE : REFS_CLS_LEAK);
}

static void flush_run(struct strict *st, struct mismatch *m, u64 *runs)
{
	if (!m->len)
		return;
	if (st->r->keep)
		keep_run(st, m);
	/*
	 * In use but free is damage; allocated but unowned is a leak, which
	 * Windows itself leaves after a power cut and refsutil leak reports
	 * as leaked clusters (F-WR-038): a warning, which the write test lab
	 * still counts against a Linux-written volume
	 */
	if (m->owned) {
		if (runs[0]++ < S8_LIST_MAX) {
			add(st->r, REFS_STRICT_ERR, "S8", "F-WR-034",
			    "clusters 0x%llx+0x%llx are in use but free in the allocator",
			    (unsigned long long)m->start,
			    (unsigned long long)m->len);
			refs_strict_at(st->r, &(struct refs_strict_place){
				.cls = REFS_CLS_INUSE, .lcn = m->start, .len = m->len });
		}
	} else if (runs[1]++ < S8_LIST_MAX) {
		if (upgrade_slot(st, m)) {
			add(st->r, REFS_STRICT_WARN, "S8", "F-WR-125",
			    "clusters 0x%llx+0x%llx are allocated but nothing owns them (the page slot a Server 2025 upgrade of 3.4 leaves)",
			    (unsigned long long)m->start,
			    (unsigned long long)m->len);
		} else {
			add(st->r, REFS_STRICT_WARN, "S8", "F-WR-038",
			    "clusters 0x%llx+0x%llx are allocated but nothing owns them (leaked, as refsutil leak reports)",
			    (unsigned long long)m->start,
			    (unsigned long long)m->len);
			refs_strict_at(st->r, &(struct refs_strict_place){
				.cls = REFS_CLS_LEAK, .lcn = m->start, .len = m->len });
		}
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

/*
 * A cluster of file data that is also a page, a fixed part or the log: two
 * owners, one of them wrong. Which one is not known, so the owners say
 * nothing certain about the allocator (spec 058 FR-024). Data shared by
 * files is no such case (F-FEAT-020).
 */
static void check_twice(struct strict *st, const struct refs_log_info *li)
{
	u64 c, first = 0, n = 0;

	for (c = 0; c < st->nclusters; c++) {
		if (!bit(st->data, c) ||
		    (!bit(st->meta, c) && (c < li->start || c >= li->end)))
			continue;
		if (!n++)
			first = c;
	}
	if (!n)
		return;
	add(st->r, REFS_STRICT_ERR, "S8", "F-WR-034",
	    "%llu clusters are file data and metadata at once (the first 0x%llx)",
	    (unsigned long long)n, (unsigned long long)first);
	st->r->exact = false;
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

		bool area24 = a->table == 0x22 && a->start == FIXED_LOW;

		if ((!a->bitmap && !small) || a->start >= n)
			continue;
		for (c = 0; c < a->len && a->start + c < n; c++) {
			u64 x = a->start + c;
			bool b = a->bitmap ? bit(a->bm, c) : a->used;

			/*
			 * the row at 0x24 does not decide alone where table
			 * 0x21 has no row (3.1 to 3.3: a full container,
			 * F-WR-130 "Coverage")
			 */
			if (!area24)
				(small ? sub : cover)[x / 8] |= 1 << (x % 8);
			if (b)
				(small ? subset : set)[x / 8] |= 1 << (x % 8);
		}
	}
	/* without its row the area at 0x24 only looks lost */
	st->r->exact = st->area;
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
		/* the 3.4 rule also on 3.1 to 3.3 (F-WR-130, C-5) */
		used = r21 ? r21->used : vol->ck.minor <= 4;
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
	if (runs[0] > S8_LIST_MAX || runs[1] > S8_LIST_MAX)
		refs_strict_at(st->r, &(struct refs_strict_place){
			.cls = runs[0] ? REFS_CLS_INUSE : REFS_CLS_LEAK,
			.total = true });
	check_twice(st, &li);
out:
	free(cover);
	free(set);
	free(sub);
	free(subset);
}

/*
 * +0x16 of the full rows of table 0x21 on 3.7 and 3.14 (F-WR-139): 0xFFFF
 * is right without file data only. With file data it is the number of the
 * other clusters; a row over several containers of both kinds has no one
 * right value and is left out. No damage to the allocation (F-WR-140).
 */
static void check_full_nc(struct strict *st)
{
	u32 i, bad = 0, minor = st->vol->ck.minor;
	u64 c, first = 0, len = 0, want = 0;

	if (minor != 7 && minor != 14)
		return;
	for (i = 0; i < st->nrows; i++) {
		const struct arow *a = &st->rows[i];
		u64 data = 0;

		if (a->table != 0x21 || !a->used || a->nc != ALLOC_NC_ALL ||
		    a->start >= st->nclusters ||
		    a->len > st->nclusters - a->start)
			continue;
		for (c = 0; c < a->len; c++)
			data += bit(st->data, a->start + c);
		if (!data ||
		    (data < a->len && a->len > st->vol->vbr.clusters_per_container))
			continue;
		if (!bad++) {
			first = a->start;
			len = a->len;
			want = a->len - data;
		}
	}
	if (!bad)
		return;
	add(st->r, REFS_STRICT_WARN, "S6", "F-WR-139",
	    "table 0x21: %u full rows with file data say that they have none, the first at 0x%llx: 0xffff, %llu expected (written by 2.0.0-beta2 to beta9; Windows does not compact them)",
	    bad, (unsigned long long)first, (unsigned long long)want);
	refs_strict_at(st->r, &(struct refs_strict_place){
		.cls = REFS_CLS_NC, .obj = 0x21, .lcn = first, .len = len,
		.have = ALLOC_NC_ALL, .want = want });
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

/*
 * S18: extended attributes (spec 050; F-FEAT-054 to F-FEAT-057, F-REC-020):
 * a 0xD0 and 0xE0 pair the reader accepts, attribute 0x40000 with it and
 * only with it, and from 3.10 on the standard information's +0x50 equal
 * to its packed size, 0 without EAs (on 3.4 and 3.7 +0x50 is part of the
 * reparse tag, also in such records kept on an upgraded volume)
 */
#define S18_ATTR_EA	0x40000
#define S18_ATTR_REPARSE	0x400
#define S18_SI_ATTR	(0x28 + 0x20)
#define S18_SI_EA	(0x28 + 0x50)

static void check_ea(struct strict *st, const struct refs_entry *e,
		     const struct refs_recval *rv)
{
	struct refs_ea_set set;
	u32 attr, size;
	int ret;

	if (rv->len < S18_SI_EA + 4)
		return;
	attr = refs_le32(rv->val + S18_SI_ATTR);
	size = refs_le32(rv->val + S18_SI_EA);
	ret = refs_ea_read_rec(st->vol, rv, &set);
	if (ret == -EOPNOTSUPP)
		return;	/* EAs below 3.8: refused per entry by the reader */
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S18", "F-FEAT-057",
		    "entry 0x%llx:0x%llx: EA information and list damaged (%d)",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number, ret);
		return;
	}
	if (!!set.n != !!(attr & S18_ATTR_EA))
		add(st->r, REFS_STRICT_ERR, "S18", "F-WR-080",
		    "entry 0x%llx:0x%llx: %u EAs, attribute 0x40000 %s",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number, set.n,
		    attr & S18_ATTR_EA ? "set" : "clear");
	/*
	 * a reparse point of an older form keeps part of its tag there
	 * (F-REC-020: 3.4 and 3.7 records on an upgraded volume)
	 */
	if (st->vol->vbr.minor >= 10 && size != set.packed &&
	    (set.n || !(attr & S18_ATTR_REPARSE)))
		add(st->r, REFS_STRICT_ERR, "S18", "F-REC-020",
		    "entry 0x%llx:0x%llx: EA size %u in the record, packed size %u",
		    (unsigned long long)e->dir_id,
		    (unsigned long long)e->file_number, size, set.packed);
	refs_ea_free(&set);
}

/* A field of the record @e names. Return: 1 + the entry, 0 without one */
static u32 keep_fix(struct strict *st, const struct refs_entry *e,
		    enum refs_strict_cls cls, enum refs_wrec_field field,
		    u64 want)
{
	struct refs_strict_fix in = { .cls = cls, .field = field,
				      .dir = e->dir_id, .want = want };
	struct refs_strict_fix *f;

	f = new_fix(st, &in, e->subtype == 1 ? 4 + 2 * e->name_len : 24);
	if (!f)
		return 0;
	if (e->subtype == 1) {
		/* the record is the name's own row (F-NS-003) */
		refs_put_le16(f->key, 0x30);
		refs_put_le16(f->key + 2, 1);
		memcpy(f->key + 4, e->name, 2 * (size_t)e->name_len);
	} else {
		/* the row of a file with more names (F-NS-005, F-NS-019) */
		refs_put_le32(f->key, 0x80000040);
		refs_put_le64(f->key + 8, e->file_number);
		refs_put_le64(f->key + 16, e->dir_id);
	}
	return st->r->nfix;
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
	s18_count_old(st, &rv, false);
	check_record(st, &rv, e->dir_id, e->file_number, false);
	ret = refs_stream_open_rec(st->vol, &rv, REFS_S_DATA_EXT, NULL, 0, &s);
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
		/*
		 * Both record sizes 0 with data in the stream: Windows sets
		 * them when the file is opened, not at replay or mount, and
		 * its own clean dismount leaves them so (F-LOG-019 "EXP-824",
		 * V): a warning, the reader takes the stream's sizes
		 */
		if (!rv.rec.size && !rv.rec.alloc_size) {
			if (si.size)
				add(r, REFS_STRICT_WARN, "S4", "F-LOG-019",
				    "file 0x%llx:0x%llx: record sizes 0, data %llu (set when the file is opened)",
				    (unsigned long long)e->dir_id,
				    (unsigned long long)e->file_number,
				    (unsigned long long)si.size);
			goto extents;
		}
		if (rv.rec.size != si.size) {
			add(r, REFS_STRICT_ERR, "S4", "F-REC-017",
			    "file 0x%llx:0x%llx: record size %llu, data %llu",
			    (unsigned long long)e->dir_id,
			    (unsigned long long)e->file_number,
			    (unsigned long long)rv.rec.size,
			    (unsigned long long)si.size);
			refs_strict_at(r, &(struct refs_strict_place){
				.cls = REFS_CLS_SIZE, .obj = e->dir_id,
				.num = e->file_number, .have = rv.rec.size,
				.want = si.size });
			keep_fix(st, e, REFS_CLS_SIZE, REFS_WREC_F_SIZE,
				 si.size);
		}
		/*
		 * The allocated size: the data attribute's, or on sparse files
		 * the bytes allocated (F-REC-018); with stream snapshots the
		 * record keeps the size before the latest one (F-FEAT-064)
		 */
		alloc = si.sparse ? si.bytes : si.alloc_size;
		/*
		 * Right after WriteEncryptedFileRaw a restored sparse
		 * encrypted file's record holds the summary's allocated size
		 * plus exactly one cluster (F-FEAT-072 F-10, V)
		 */
		if (si.sparse && (rv.rec.attributes_raw & S4_ATTR_ENC) &&
		    (rv.rec.attributes_raw & S4_ATTR_SPARSE) &&
		    rv.rec.alloc_size == alloc + st->vol->vbr.cluster_size)
			goto extents;
		if (si.layers <= 1 && rv.rec.alloc_size != alloc) {
			add(r, REFS_STRICT_ERR, "S4", "F-REC-018",
			    "file 0x%llx:0x%llx: record allocated size %llu, data %llu%s",
			    (unsigned long long)e->dir_id,
			    (unsigned long long)e->file_number,
			    (unsigned long long)rv.rec.alloc_size,
			    (unsigned long long)alloc,
			    si.sparse ? " (sparse: bytes allocated)" : "");
			refs_strict_at(r, &(struct refs_strict_place){
				.cls = REFS_CLS_SIZE, .obj = e->dir_id,
				.num = e->file_number, .have = rv.rec.alloc_size,
				.want = alloc });
			keep_fix(st, e, REFS_CLS_SIZE, REFS_WREC_F_ALLOC,
				 alloc);
		}
extents:
		own_extents(st, s, e);
		refs_stream_close(s);
	}
	own_named(st, &rv, e, !sys0);
	check_ea(st, e, &rv);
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
	s18_count_old(st, &rv, true);
	own_named(st, &rv, e, true);
	check_ea(st, e, &rv);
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

	if (!d || st->upg_pending)
		return;
	/*
	 * 3.1 to 3.4: the next number (F-WR-097); 3.7, 3.14: the last one.
	 * So have the 3.4 volumes a newer Windows holds under an upgrade cap
	 * (VBR flag 0x80): EXP-070 to EXP-077, all eight
	 */
	ok = st->vol->vbr.minor <= 4 &&
	     !(st->vol->vbr.flags & VBR_FLAG_UPGRADE) ?
	     num < d->counter : num <= d->counter;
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
	if (skipped(st, t.table_id))
		global_tree(st->vol, REFS_ROOT_OBJECT2, &t);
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

	/* no counter on disk on 3.4 (F-WR-039), nor on 3.1 to 3.3 (F-WR-097) */
	if (vol->vbr.minor <= 4)
		return;
	for (k = 0; k < 2; k++) {
		const struct refs_global_root *g = &vol->ck.groots[roots[k]];
		struct refs_page *pg;

		if (skipped(st, g->table_id))
			return;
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

/* Whether the names of the directory ignore case (F-NS-024) */
static bool ignores_case(struct strict *st, u64 dir)
{
	struct refs_entry e = { .dir_id = dir, .is_dir = true };
	struct refs_recval rv;
	struct refs_record rec;

	if (st->nocase >= 0)
		return st->nocase;
	st->nocase = 0;
	if (refs_ns_record(st->ns, &e, &rv))
		return false;	/* the listing reports it */
	if (!refs_record_parse(rv.val, rv.len, REFS_REC_DIR, &rec))
		st->nocase = !(rec.flags_raw & REFS_NS_CASE_SENSITIVE);
	refs_recval_free(&rv);
	return st->nocase;
}

/*
 * S5: a name that differs from the one before it only in case. Such rows are
 * neighbours (F-NS-028), and outside a case-sensitive directory a lookup
 * finds one of them for both. Not damage: Windows made such a pair on 1.x
 * (F-V1X-057 (d)).
 */
static void check_same_name(struct strict *st, const struct refs_entry *e)
{
	u32 len = 2 * (u32)e->name_len;

	if (!st->last_name)
		return;
	if (st->last_units == e->name_len && e->name_len &&
	    refs_name_eq_nocase(st->ns->upcase, st->last_name, st->last_units,
				e->name, e->name_len) &&
	    !refs_name_eq_exact(st->last_name, st->last_units, e->name,
				e->name_len) &&
	    ignores_case(st, e->dir_id))
		add(st->r, REFS_STRICT_WARN, "S5", "F-NS-028",
		    "directory 0x%llx: two names differ only in case",
		    (unsigned long long)e->dir_id);
	st->last_units = e->name_len;
	memcpy(st->last_name, e->name, len);
}

static int on_entry(void *ctx, const struct refs_entry *e)
{
	struct strict *st = ctx;
	struct file_ent *f;
	bool named;
	u64 num;

	if (++st->entries > NAMES_BUDGET)
		return -E2BIG;
	check_same_name(st, e);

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
	/* where the record is, while a name tells it: the count comes later */
	if (!f->fix && (f->links != 1 || f->names > 1))
		f->fix = keep_fix(st, e, REFS_CLS_NONE, REFS_WREC_F_LINKS, 0);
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

/*
 * A folder the parent-child table misses still owns what is in it, and
 * Windows keeps one that nothing names any more (F-WR-085)
 */
static int obj_dir(void *ctx, const struct refs_object *o)
{
	struct strict *st = ctx;
	u32 schema;

	/* one that cannot be read: own_object() tells */
	if (skipped(st, o->id) || refs_obj_schema(st->vol, o, &schema) ||
	    schema != REFS_SCHEMA_DIRECTORY)
		return 0;
	return add_dir(st, o->id);
}

static void check_names(struct strict *st)
{
	struct refs_strict_report *r = st->r;
	struct refs_tree t;
	u64 i, n;
	int ret;

	st->last_name = malloc(2 * 0x10000);
	if (!st->last_name) {
		s8_skip(st, "out of memory");
		return;
	}
	ret = add_dir(st, REFS_NS_ROOT);
	global_tree(st->vol, REFS_ROOT_PARENT_CHILD, &t);
	if (!ret && !skipped(st, t.table_id))
		ret = refs_tree_iter(&t, pc_row, st, NULL);
	if (ret) {
		add(r, REFS_STRICT_ERR, "S1", "F-WR-025",
		    "parent-child table unreadable (%d)", ret);
		refs_strict_at(r, &(struct refs_strict_place){
			.cls = REFS_CLS_PARENT });
		return;
	}
	if (refs_obj_iter(st->vol, obj_dir, st))
		s8_skip(st, "the folders could not all be found");
	if (st->ndirs > 1)
		qsort(st->dirs, st->ndirs, sizeof(*st->dirs), cmp_u64);
	for (i = 0, n = 0; i < st->ndirs; i++)
		if (!n || st->dirs[n - 1] != st->dirs[i])
			st->dirs[n++] = st->dirs[i];
	st->ndirs = n;
	for (i = 0; i < st->ndirs; i++) {
		load_ids(st, st->dirs[i]);
		check_dir_own(st, st->dirs[i]);
		st->last_units = 0;
		st->nocase = -1;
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

		if (f->used && f->names != f->links) {
			add(r, REFS_STRICT_ERR, "S5", "F-REC-024",
			    "file 0x%llx:0x%llx: link count %u, %u names",
			    (unsigned long long)f->dir,
			    (unsigned long long)f->num, f->links, f->names);
			refs_strict_at(r, &(struct refs_strict_place){
				.cls = REFS_CLS_LINKS, .obj = f->dir, .num = f->num,
				.have = f->links, .want = f->names });
			if (f->fix) {
				r->fix[f->fix - 1].cls = REFS_CLS_LINKS;
				r->fix[f->fix - 1].want = f->names;
			}
		}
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
		 * 3.14: a row keeps the hash it was written with; the
		 * upgrade leaves object 0x530 as 3.7 or Windows 10 wrote it
		 * (F-WR-126 "Other tables") and a later write never rehashes
		 * it (F-WR-044 "After the upgrade to 3.14", V). 3.7's rule
		 * differs from the plain one only on a descriptor with a
		 * byte-identical entry pair, which Server 2025 and Windows
		 * 11 never store: either rule is accepted on 3.14
		 */
		if (h != tab.r[i].hash && v->minor == 14 &&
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

/*
 * ---- 3.1, 3.2, 3.3 (spec 049) ----
 *
 * S18, the version form: what every 3.1, 3.2 or 3.3 volume holds whatever
 * Windows wrote (FR-003); S19, the per-file leaf page of the 3.1/3.2 record
 * form (FR-004); S9, the container counters (F-WR-130, C-1); S16's root
 * data block words (C-2). Every constant from refs_strict_ver.c.
 */
#define CK_SELF_OFF_OLD		0xD0	/* F-V31-002, F-V32-004 */
#define CK_REF_SIZE_OLD		0x68
#define CK_FLAG_INDIRECT	0x200	/* F-CKPT-026 */
#define SUM_DATA_START		0x40	/* F-WR-103: P (3.1, 3.2) */
#define SUM_ZONE_ADDR		REFS_AAREA_ZONES
#define SUM_ZONE_SIZE		REFS_AZONE_SIZE
#define ZONE_META		0x011	/* class 1, range type 2 (F-WR-103) */
#define ZONE_DATA		0x012	/* class 2, range type 2 */

/* The 12 system objects of a format (F-WR-089, F-WR-068) */
static const u64 sys_objs[] = { 0x7, 0x8, 0x9, 0xA, 0xD, 0x500, 0x501, 0x520,
				0x530, 0x540, 0x541, 0x600 };

/* ru(T x per_mille / 1000): the integer division first (F-WR-103) */
static u64 share_of(const struct strict *st, u32 per_mille)
{
	u64 c = st->vol->vbr.clusters_per_container;
	u64 x = st->vol->vbr.clusters * per_mille / 1000;

	return (x + c - 1) / c * c;
}

static void s18_vbr_ckpt(struct strict *st)
{
	const struct refs_strict_ver *ov = st->ov;
	struct refs_volume *vol = st->vol;
	u8 *ck;
	u64 cont;

	if (vol->vbr.flags != ov->vbr_flags)
		add(st->r, REFS_STRICT_ERR, "S18", "F-V32-003",
		    "boot sector flags 0x%x, 3.%u writes 0x%x", vol->vbr.flags,
		    ov->minor, ov->vbr_flags);
	cont = vol->vbr.cont_size_default ? 0 : vol->vbr.container_size;
	if (cont != ov->vbr_cont)
		add(st->r, REFS_STRICT_ERR, "S18", "F-V31-004",
		    "boot sector container size 0x%llx, 3.%u writes 0x%llx",
		    (unsigned long long)cont, ov->minor,
		    (unsigned long long)ov->vbr_cont);
	ck = malloc(vol->vbr.cluster_size);
	if (!ck)
		return;
	if (refs_read_cluster(vol->dev, &vol->vbr, vol->ck.lcn, ck)) {
		add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-004",
		    "checkpoint at cluster 0x%llx unreadable",
		    (unsigned long long)vol->ck.lcn);
		free(ck);
		return;
	}
	if (refs_le32(ck + REFS_CKPT_SELF_REF_OFF) != CK_SELF_OFF_OLD ||
	    refs_le32(ck + REFS_CKPT_REF_SIZE_OFF) != CK_REF_SIZE_OLD ||
	    (refs_le32(ck + REFS_CKPT_FLAGS_OFF) & CK_FLAG_INDIRECT) ||
	    refs_le32(ck + REFS_CKPT_ROOT_COUNT_OFF) != REFS_CKPT_ROOT_COUNT ||
	    refs_le16(ck + REFS_CKPT_FMT_MAJOR_OFF) ||
	    refs_le16(ck + REFS_CKPT_FMT_MINOR_OFF))
		add(st->r, REFS_STRICT_ERR, "S18", "F-V32-004",
		    "checkpoint form: self offset 0x%x, references 0x%x, %u roots, flags 0x%x, format version %u.%u (3.%u: 0xD0, 0x68, a direct list of 13, 0.0)",
		    refs_le32(ck + REFS_CKPT_SELF_REF_OFF),
		    refs_le32(ck + REFS_CKPT_REF_SIZE_OFF),
		    refs_le32(ck + REFS_CKPT_ROOT_COUNT_OFF),
		    refs_le32(ck + REFS_CKPT_FLAGS_OFF),
		    refs_le16(ck + REFS_CKPT_FMT_MAJOR_OFF),
		    refs_le16(ck + REFS_CKPT_FMT_MINOR_OFF), ov->minor);
	if (vol->ck.minor != vol->vbr.minor || vol->ck.major != REFS_MAJOR)
		add(st->r, REFS_STRICT_ERR, "S18", "F-CKPT-005",
		    "checkpoint of version %u.%u on a 3.%u volume", vol->ck.major,
		    vol->ck.minor, ov->minor);
	if (vol->ck.flags != ov->ck_flags)
		add(st->r, REFS_STRICT_ERR, "S18", "F-V31-009",
		    "checkpoint flags 0x%x, 3.%u writes 0x%x", vol->ck.flags,
		    ov->minor, ov->ck_flags);
	free(ck);
}

/* The schema table: rows, the three record schemas, roots 3 and 9 equal */
struct schema_walk {
	u32 rows;
	u32 have;	/* bit 0: 0x110, 1: 0x170, 2: 0x120, 3: 0x180, ... */
	u64 hash;
	struct pair_walk pw;
};

static int schema_row(void *ctx, const struct refs_row *row)
{
	static const u32 ids[] = { 0x110, 0x170, 0x120, 0x180, 0x190, 0x1A0 };
	struct schema_walk *w = ctx;
	u32 i;

	w->rows++;
	hash_row(&w->pw, row);
	if (row->key_len < 4)
		return 0;
	for (i = 0; i < ARRAY_SIZE(ids); i++)
		if (refs_le32(row->key) == ids[i])
			w->have |= 1u << i;
	return 0;
}

static void s18_schemas(struct strict *st)
{
	static const int roots[2] = { REFS_ROOT_SCHEMA, REFS_ROOT_SCHEMA2 };
	const struct refs_strict_ver *ov = st->ov;
	struct schema_walk w[2] = {};
	u32 want = ov->minor == 3 ? 0x38 : 0x7;	/* 0x180/0x190/0x1A0 or 0x110/0x170/0x120 */
	struct refs_tree t;
	int i;

	for (i = 0; i < 2; i++) {
		w[i].pw.hash = 0xcbf29ce484222325ULL;
		global_tree(st->vol, roots[i], &t);
		if (refs_tree_iter(&t, schema_row, &w[i], NULL)) {
			add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-032",
			    "schema table copy %d unreadable", roots[i]);
			return;
		}
	}
	if (w[0].rows != w[1].rows || w[0].pw.hash != w[1].pw.hash)
		add(st->r, REFS_STRICT_ERR, "S18", "F-WR-127",
		    "schema table roots 3 and 9 differ (%u and %u rows)",
		    w[0].rows, w[1].rows);
	if (w[0].rows != ov->nschemas)
		add(st->r, REFS_STRICT_ERR, "S18", "F-V32-005",
		    "schema table of %u rows, 3.%u has %u", w[0].rows, ov->minor,
		    ov->nschemas);
	/* 3.1, 3.2 lack 0x180, 0x190, 0x1A0; 3.3 holds both sets (F-V31-008) */
	if ((w[0].have & want) != want ||
	    (ov->minor != 3 && (w[0].have & 0x38)))
		add(st->r, REFS_STRICT_ERR, "S18", "F-V31-008",
		    "schema table holds the record schemas of another version (set 0x%x)",
		    w[0].have);
}

/* Table 0x21's summary words (F-WR-103, F-WR-130): a warning when other */
static void s18_summary(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	const struct refs_global_root *g = &vol->ck.groots[REFS_ROOT_ALLOC_MEDIUM];
	const struct refs_strict_ver *ov = st->ov;
	u64 z = share_of(st, ov->data_per_mille), t = vol->vbr.clusters;
	struct refs_page *pg;
	const u8 *a;
	bool bad;

	if (refs_page_read(&vol->pc, g->real ? NULL : &vol->cmap,
			   &vol->ck.roots[REFS_ROOT_ALLOC_MEDIUM], g->table_id,
			   REFS_PAGE_ROOT, &pg))
		return;		/* S7 reports it */
	if (refs_le32(pg->data + IROOT_OFF) < IROOT_AREA + SUM_ZONE_ADDR +
	    3 * SUM_ZONE_SIZE ||
	    pg->size < IROOT_OFF + IROOT_AREA + SUM_ZONE_ADDR + 3 * SUM_ZONE_SIZE) {
		refs_page_put(pg);
		return;
	}
	a = pg->data + IROOT_OFF + IROOT_AREA;
	if (!ov->sum_word) {
		bad = refs_le64(a) || refs_le64(a + SUM_DATA_START) != z ||
		      refs_le64(a + SUM_ZONE_ADDR);
	} else {
		const u8 *e = a + SUM_ZONE_ADDR;

		bad = refs_le64(a) != ov->sum_word ||
		      refs_le64(e) || refs_le64(e + 8) != z ||
		      refs_le16(e + 16) != ZONE_META ||
		      refs_le64(e + SUM_ZONE_SIZE) != z ||
		      refs_le64(e + SUM_ZONE_SIZE + 8) != t - z ||
		      refs_le16(e + SUM_ZONE_SIZE + 16) != ZONE_DATA ||
		      refs_le64(e + 2 * SUM_ZONE_SIZE + 8);
	}
	if (bad)
		add(st->r, REFS_STRICT_WARN, "S18", "F-WR-103",
		    "table 0x21 summary: word 0x%llx, not the 3.%u form (%s 0x%llx)",
		    (unsigned long long)refs_le64(a), ov->minor,
		    ov->sum_word ? "zones [0, M) and [M, T), M" : "+0x40 = P",
		    (unsigned long long)z);
	refs_page_put(pg);
}

/* Objects: the 12 of format, folders, and 0x30/0x40 only on 3.3 (F-WR-087) */
static void s18_object(struct strict *st, u64 id)
{
	u32 i;

	if (id >= REFS_PAGE_FIRST_DIR_ID)
		return;
	for (i = 0; i < ARRAY_SIZE(sys_objs); i++)
		if (sys_objs[i] == id) {
			st->sys_seen |= 1u << i;
			return;
		}
	if (id == 0x30 || id == 0x40)
		add(st->r, st->ov->newer_objs ? REFS_STRICT_INFO :
		    REFS_STRICT_ERR, "S18", "F-WR-087",
		    st->ov->newer_objs ?
		    "object 0x%llx: written by a newer Windows under an upgrade cap" :
		    "object 0x%llx on 3.%u (no Windows writes it there)",
		    (unsigned long long)id, st->ov->minor);
	else
		add(st->r, REFS_STRICT_WARN, "S18", "F-WR-089",
		    "object 0x%llx is none of the system objects of 3.%u",
		    (unsigned long long)id, st->ov->minor);
}

static void s18_objects_done(struct strict *st)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sys_objs); i++)
		if (!(st->sys_seen & (1u << i)))
			add(st->r, REFS_STRICT_ERR, "S18", "F-WR-089",
			    "system object 0x%llx missing",
			    (unsigned long long)sys_objs[i]);
}

/* A record's schema against the version (S18) */
static void s18_record(struct strict *st, const struct refs_recval *rv,
		       u64 dir, u64 num, bool is_dir)
{
	u32 want = is_dir ? st->ov->dir_schema : st->ov->file_schema;

	if (rv->rec.schema != want)
		add(st->r, REFS_STRICT_ERR, "S18", "F-V32-005",
		    "%s 0x%llx:0x%llx: record schema 0x%x, 3.%u writes 0x%x",
		    is_dir ? "directory" : "file", (unsigned long long)dir,
		    (unsigned long long)num, rv->rec.schema, st->ov->minor,
		    want);
}

/*
 * S18 on 3.7 and 3.14: the records an upgrade left in the form of the version
 * before (F-REC-083, F-WR-126). Windows leaves them too, until something
 * opens the file, so this is never a finding against the volume; but it is
 * the one thing that differs from a volume whose files Windows has read.
 * Not counted: object 0x520, where Server 2025 leaves three for good
 * (F-WR-125, Q-106), and the root folder, which is no entry of a folder.
 */
static void s18_count_old(struct strict *st, const struct refs_recval *rv,
			  bool is_dir)
{
	enum refs_wconv_from f;

	if (st->ov || rv->holder == S19_SYSDIR)
		return;
	f = refs_wconv_kind(refs_wver_key(&st->vol->vbr), rv->rec.schema, is_dir);
	if (f != REFS_WCONV_FROM34 && f != REFS_WCONV_FROM37)
		return;
	if (is_dir)
		st->old_dirs++;
	else
		st->old_files++;
}

static void s18_old_done(struct strict *st)
{
	if (st->old_files || st->old_dirs)
		add(st->r, REFS_STRICT_INFO, "S18", "F-REC-083",
		    "%u file and %u folder records have the form of the version before the upgrade (Windows converts one when it opens it)",
		    st->old_files, st->old_dirs);
}

static int cmp_lcn(const void *a, const void *b)
{
	return cmp_u64(a, b);
}

/*
 * S19 (FR-004): a 0x110 or 0x170 record whose rows live in a leaf page
 * names it from an index row of its embedded root (F-WR-127: one row at
 * format; Windows' own records also have two rows, or a level 2 root over
 * an inner page, so every row is checked, not their number). Each page is
 * read through the reader's checked path (S1: checksum, signature, volume
 * signature, self LCNs), lies one level below the root, carries the table
 * ID of the folder that holds the record (F-WR-087), and no other record
 * names it (S8)
 */
static void s19_page(struct strict *st, const struct refs_recval *rv,
		     const struct refs_tree *t, u64 dir, u64 num, u8 level,
		     const struct refs_row *row)
{
	struct refs_volume *vol = st->vol;
	struct refs_pageref ref;
	struct refs_page *pg;
	u64 id;
	int ret;

	if (row->val_len != REFS_REF_ROW_SIZE ||
	    refs_pageref_parse(row->val, row->val_len, REFS_REF_ROW_SIZE,
			       vol->vbr.clusters_per_page, &ref)) {
		add(st->r, REFS_STRICT_ERR, "S19", "F-WR-127",
		    "record 0x%llx:0x%llx: an index row is not a page reference",
		    (unsigned long long)dir, (unsigned long long)num);
		return;
	}
	ret = refs_page_read(&vol->pc, &vol->cmap, &ref, rv->holder,
			     refs_tree_page_flags(t), &pg);
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S19", "F-WR-127",
		    "record 0x%llx:0x%llx: page at 0x%llx unreadable (%d)",
		    (unsigned long long)dir, (unsigned long long)num,
		    (unsigned long long)ref.lcn[0], ret);
		return;
	}
	id = refs_le64(pg->data + REFS_HDR_TABLE_LO_OFF);
	if (pg->level + 1 != level)
		add(st->r, REFS_STRICT_ERR, "S19", "F-WR-127",
		    "record 0x%llx:0x%llx: page 0x%llx is at level %u below a root of level %u",
		    (unsigned long long)dir, (unsigned long long)num,
		    (unsigned long long)ref.lcn[0], pg->level, level);
	else if (id != rv->holder)
		/*
		 * a moved record's pages keep the old ID until rewritten:
		 * Windows' own form on 3.1 and 3.2 (F-WR-087 W-4, V) and
		 * after an upgrade (F-WR-125): noted only
		 */
		add(st->r, REFS_STRICT_INFO, "S19",
		    vol->vbr.minor <= 2 ? "F-WR-087" : "F-WR-125",
		    "record 0x%llx:0x%llx: page 0x%llx kept the table ID of folder 0x%llx (moved?)",
		    (unsigned long long)dir, (unsigned long long)num,
		    (unsigned long long)ref.lcn[0], (unsigned long long)id);
	refs_page_put(pg);
	if (st->nleaves == st->lcap) {
		u32 cap = st->lcap ? 2 * st->lcap : 64;
		u64 *n = realloc(st->leaves, cap * sizeof(*n));

		if (!n)
			return;
		st->leaves = n;
		st->lcap = cap;
	}
	st->leaves[st->nleaves++] = ref.lcn[0];
}

/* S19: object 0x520 and the index root word +0x14 (F-BTREE-022) */
#define S19_VOLVAL	0x14

static void s19_leaf(struct strict *st, const struct refs_recval *rv, u64 dir,
		     u64 num)
{
	struct refs_volume *vol = st->vol;
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .emb = rv->val, .emb_len = rv->len,
			       .table_id = rv->holder };
	struct refs_page *pg;
	struct refs_row row;
	u32 i;
	int ret;

	if (rv->rec.schema != REFS_SCHEMA_FILE_31 &&
	    rv->rec.schema != REFS_SCHEMA_DIRREC_31)
		return;
	ret = refs_tree_root(&t, &pg);
	if (ret) {
		add(st->r, REFS_STRICT_ERR, "S19", "F-WR-127",
		    "record 0x%llx:0x%llx: embedded root unreadable (%d)",
		    (unsigned long long)dir, (unsigned long long)num, ret);
		return;
	}
	if (pg->level && !pg->nrows)
		add(st->r, REFS_STRICT_ERR, "S19", "F-WR-127",
		    "record 0x%llx:0x%llx: embedded root of level %u without rows",
		    (unsigned long long)dir, (unsigned long long)num,
		    pg->level);
	/*
	 * every record outside object 0x520 (whose system files keep their
	 * rows in the record at format, F-WR-127) has its rows in leaf pages
	 * and +0x14 = 2 (F-WR-087 "Record header words and growth": +0x18 = 0
	 * never seen, V). +0x16 is not checked: F-WR-087 saw 0, but Windows'
	 * own records in folder 0x703 of the EXP-813 to 822 images carry 1
	 * (asked as W-14)
	 */
	if (rv->holder != S19_SYSDIR && !pg->level)
		add(st->r, REFS_STRICT_ERR, "S19", "F-WR-087",
		    "record 0x%llx:0x%llx: rows in the embedded root (no leaf page)",
		    (unsigned long long)dir, (unsigned long long)num);
	if (rv->holder != S19_SYSDIR && rv->len >= S19_VOLVAL + 2 &&
	    refs_le16(rv->val + S19_VOLVAL) != 2)
		add(st->r, REFS_STRICT_ERR, "S19", "F-WR-087",
		    "record 0x%llx:0x%llx: index root +0x14 %u (2 expected)",
		    (unsigned long long)dir, (unsigned long long)num,
		    refs_le16(rv->val + S19_VOLVAL));
	for (i = 0; pg->level && i < pg->nrows; i++) {
		refs_page_row(pg, i, &row);
		s19_page(st, rv, &t, dir, num, pg->level, &row);
	}
	refs_page_put(pg);
}

/* S8 part of S19: a leaf page named by two records */
static void s19_done(struct strict *st)
{
	u32 i;

	if (st->nleaves > 1)
		qsort(st->leaves, st->nleaves, sizeof(*st->leaves), cmp_lcn);
	for (i = 1; i < st->nleaves; i++)
		if (st->leaves[i] == st->leaves[i - 1])
			add(st->r, REFS_STRICT_ERR, "S8", "F-WR-127",
			    "leaf page 0x%llx is named by two records",
			    (unsigned long long)st->leaves[i]);
}

static void check_record(struct strict *st, const struct refs_recval *rv,
			 u64 dir, u64 num, bool is_dir)
{
	if (st->ov)
		s18_record(st, rv, dir, num, is_dir);
	s19_leaf(st, rv, dir, num);
}

/*
 * A directory's own record, once per directory (S18, S19), on the volumes
 * that can hold the 3.1 record form: 3.1 to 3.3 and volumes made by 3.1 or
 * 3.2 (boot sector flag 0x08, F-V31-003, F-V32-003); the pages are owned by
 * the listing (own_dir_record()) and S19
 */
#define VBR_FLAG_OLD_FORM	0x08

static void check_dir_own(struct strict *st, u64 dir)
{
	struct refs_entry e = { .dir_id = dir, .is_dir = true };
	struct refs_recval rv;

	if (!st->ov && !(st->vol->vbr.flags & VBR_FLAG_OLD_FORM))
		return;
	if (refs_ns_record(st->ns, &e, &rv))
		return;		/* the listing reports it */
	check_record(st, &rv, dir, 0, true);
	refs_recval_free(&rv);
}

/*
 * S9 on 3.1 to 3.4 (F-WR-130, C-1; F-WR-078): +0x20 of every container row
 * is C minus the free clusters table 0x21 has in its range (a range without a
 * row is used); +0x28 is fixed on 3.1 (4 clusters, 1 at 64 KiB, on the
 * container of the log control blocks, else 0). From 3.2 on +0x28 is live,
 * "the container's metadata page clusters", but whether the allocator runs and
 * the log control blocks count: the clusters table 0x21 marks used, minus
 * clusters 0 to 0x23, the checkpoint clusters, the last 4 clusters, the first
 * row of table 0x22 and file data (F-WR-130, C-6 = M-9). From 3.7 on the
 * counters are not kept there.
 */
struct s9_walk {
	struct strict *st;
	struct refs_log_info li;
	const char *fact;
	bool live28;
	u64 bad20;
	u64 bad28;
	u64 unsure;		/* 3.4: rows not judged, see s9_unsure() */
	bool from31;		/* 3.4: the volume was once 3.1 */
	u32 next;		/* the container after the last one found */
	u8 *used;		/* one bit per cluster: used by table 0x21 */
	u64 area;		/* the length of table 0x22's row at 0x24 */
};

/* The clusters table 0x21 marks used; no row counts as used */
static int s9_used(struct s9_walk *w)
{
	const struct strict *st = w->st;
	u64 n = st->nclusters, c, end;
	u32 i;

	w->used = malloc(n / 8 + 1);
	if (!w->used)
		return -ENOMEM;
	memset(w->used, 0xFF, n / 8 + 1);
	for (i = 0; i < st->nrows; i++) {
		const struct arow *a = &st->rows[i];

		if (a->table == 0x22 && a->start == FIXED_LOW)
			w->area = a->len;
		if (a->table != 0x21 || a->start >= n)
			continue;
		end = a->len < n - a->start ? a->start + a->len : n;
		for (c = a->start; c < end; c++)
			if (!(a->bitmap ? bit(a->bm, c - a->start) : a->used))
				w->used[c / 8] &= ~(1 << (c % 8));
	}
	return 0;
}

/* Allocated clusters of the container [s, s + c) */
static u64 alloc21(const struct s9_walk *w, u64 s, u64 c)
{
	u64 i, used = 0;

	for (i = s; i < s + c; i++)
		used += bit(w->used, i);
	return used;
}

/* Cluster @l counts in +0x28 from 3.2 on */
static bool is_meta28(const struct s9_walk *w, u64 l)
{
	const struct strict *st = w->st;
	u32 k;

	if (!bit(w->used, l) || bit(st->data, l) || l < FIXED_LOW + w->area ||
	    l >= st->nclusters - 4)
		return false;
	for (k = 0; k < REFS_SUPB_CKPT_COUNT; k++)
		if (l >= st->vol->sb.ckpt_lcn[k] &&
		    l < st->vol->sb.ckpt_lcn[k] + st->vol->vbr.clusters_per_page)
			return false;
	return true;
}

/* +0x28 from 3.2 on: the metadata clusters of the container [s, s + c) */
static u64 meta28(const struct s9_walk *w, u64 s, u64 c)
{
	u64 i, n = 0;

	for (i = s; i < s + c; i++)
		n += is_meta28(w, i);
	return n;
}

/*
 * No verdict on +0x28 of 3.4: file data and metadata pages in one container,
 * outside the runs of tables 0x20 and 0x22 (F-WR-078: not verified); or a
 * volume that was once 3.1: Windows goes on counting there from what 3.1 kept
 * (F-WR-078)
 */
static bool s9_unsure(const struct s9_walk *w, u64 s, u64 c)
{
	const struct strict *st = w->st;
	bool data = false, meta = false;
	u64 i;
	u32 k;

	if (st->vol->vbr.minor != 4)
		return false;
	if (w->from31)
		return true;
	for (i = s; i < s + c && !(data && meta); i++) {
		bool d = bit(st->data, i), m = is_meta28(w, i), run = false;

		if (!(d && !data) && !(m && !meta))
			continue;
		for (k = 0; k < st->nrows && !run; k++)
			run = st->rows[k].table != 0x21 &&
			      i >= st->rows[k].start &&
			      i < st->rows[k].start + st->rows[k].len;
		if (run)
			continue;
		data |= d;
		meta |= m;
	}
	return data && meta;
}

/*
 * S9 on 3.1 at 4 KiB (F-CONT-010, V): a run-time container's row whose area
 * at +0x50 is not zero holds 16 parity words over the CRC32C of every
 * cluster table 0x21 marks allocated in it (refs_cslot_add()); stale words
 * make Server 2016 fail its checkpoint (F-WR-133). The format-time
 * container keeps zeros and is not checked; nor is a container that holds
 * file data (only noted: the rule is verified on metadata containers).
 */
static void s9_cslot(struct s9_walk *w, const struct refs_row *row,
		     const struct refs_cont *k)
{
	struct strict *st = w->st;
	u32 cs = st->vol->vbr.cluster_size, count, i, j, diff = 0;
	u32 have[REFS_CSLOT_WORDS], p[REFS_CSLOT_WORDS] = { 0 };
	u64 l;
	u8 *buf;

	if (st->vol->vbr.minor != 1 || cs != 4096 || !k->start ||
	    row->val_len < REFS_CONT_FIXED_SIZE)
		return;
	count = refs_le32(row->val + REFS_CONT_RANGE_COUNT_OFF);
	if (count > REFS_CONT_MAX_RANGES ||
	    row->val_len != REFS_CSLOT_OFF + REFS_CSLOT_BYTES +
			    count * REFS_CONT_RANGE_SIZE)
		return;
	refs_cslot_get(row->val + REFS_CSLOT_OFF, have);
	for (i = 0, j = 0; i < REFS_CSLOT_WORDS; i++)
		j |= have[i];
	if (!j)
		return;
	/*
	 * the rule is verified on containers of copy-on-write metadata pages
	 * only; one holding file data, which Windows rewrites in place, does
	 * not fit it (F-CONT-010: Windows' own 3.1 data containers)
	 */
	for (l = k->start; l < k->start + k->len; l++)
		if (bit(st->data, l))
			break;
	if (l < k->start + k->len) {
		add(st->r, REFS_STRICT_INFO, "S9", "F-CONT-010",
		    "container 0x%llx (cluster 0x%llx): checksum slots not checked, it holds file data",
		    (unsigned long long)k->id, (unsigned long long)k->start);
		return;
	}
	buf = malloc(cs);
	if (!buf)
		return;
	for (i = 0; i < st->nrows; i++) {
		const struct arow *a = &st->rows[i];
		u64 lo = a->start > k->start ? a->start : k->start;
		u64 hi = a->start + a->len < k->start + k->len ?
			 a->start + a->len : k->start + k->len;

		if (a->table != 0x21)
			continue;
		for (l = lo; l < hi; l++) {
			if (!(a->bitmap ? bit(a->bm, l - a->start) : a->used))
				continue;
			if (refs_dev_read(st->vol->pc.dev, l * cs, buf, cs)) {
				add(st->r, REFS_STRICT_ERR, "S1", "F-CONT-010",
				    "container 0x%llx: cluster 0x%llx unreadable",
				    (unsigned long long)k->id,
				    (unsigned long long)l);
				free(buf);
				return;
			}
			refs_cslot_add(p, refs_crc32c(buf, cs),
				       (u32)(l - k->start));
		}
	}
	free(buf);
	for (j = 0; j < REFS_CSLOT_WORDS; j++)
		diff += p[j] != have[j];
	if (diff)
		add(st->r, REFS_STRICT_ERR, "S9", "F-CONT-010",
		    "container 0x%llx (cluster 0x%llx): %u of 16 checksum slot words at +0x50 differ from its clusters (P0 0x%08x, computed 0x%08x)",
		    (unsigned long long)k->id, (unsigned long long)k->start,
		    diff, have[0], p[0]);
}

/* The container of a row, if it is one the check can judge */
static const struct refs_cont *s9_cont(struct s9_walk *w,
				       const struct refs_row *row)
{
	const struct strict *st = w->st;
	u64 c = st->vol->vbr.clusters_per_container;
	const struct refs_cont *k = NULL;
	u32 i, n = st->vol->cmap.count;

	if (row->key_len < 8 || row->val_len < 0x30)
		return NULL;
	/* both in order, as a rule: the next one is the one */
	for (i = 0; i < n && !k; i++) {
		const struct refs_cont *e = &st->vol->cmap.e[(w->next + i) % n];

		if (e->id == refs_le64(row->key))
			k = e;
	}
	if (k)
		w->next = k - st->vol->cmap.e + 1;
	if (!k || k->start >= st->nclusters || k->len != c ||
	    k->start + c > st->nclusters)
		return NULL;
	return k;
}

/*
 * A container wholly inside the log with +0x28 = 0: 3.1 kept nothing there, a
 * volume made by 3.2 or later has all its clusters (F-WR-078)
 */
static int s9_from31(void *ctx, const struct refs_row *row)
{
	struct s9_walk *w = ctx;
	const struct refs_cont *k = s9_cont(w, row);

	if (k && k->start >= w->li.start && k->start + k->len <= w->li.end &&
	    !refs_le64(row->val + 0x28))
		w->from31 = true;
	return 0;
}

static int s9_row(void *ctx, const struct refs_row *row)
{
	struct s9_walk *w = ctx;
	struct strict *st = w->st;
	u64 c = st->vol->vbr.clusters_per_container, s, a20, m28, want;
	bool ctl;
	const struct refs_cont *k = s9_cont(w, row);

	if (!k)
		return 0;
	s = k->start;
	s9_cslot(w, row, k);
	a20 = refs_le64(row->val + 0x20);
	m28 = refs_le64(row->val + 0x28);
	want = alloc21(w, s, c);
	if (a20 != want)
		new_fix(st, &(struct refs_strict_fix){ .cls = REFS_CLS_CONT,
			.dir = k->id, .at = 0x20, .want = want }, 0);
	if (a20 != want && w->bad20++ < S8_LIST_MAX) {
		add(st->r, REFS_STRICT_ERR, "S9", w->fact,
		    "container 0x%llx (cluster 0x%llx): +0x20 says %llu allocated, table 0x21 %llu",
		    (unsigned long long)k->id, (unsigned long long)s,
		    (unsigned long long)a20, (unsigned long long)want);
		refs_strict_at(st->r, &(struct refs_strict_place){
			.cls = REFS_CLS_CONT, .obj = k->id, .num = 0x20,
			.lcn = s, .len = c, .have = a20, .want = want });
	}
	if (w->live28) {
		want = meta28(w, s, c);
		if (w->from31 && m28 > a20)
			add(st->r, REFS_STRICT_ERR, "S9", w->fact,
			    "container 0x%llx (cluster 0x%llx): +0x28 %llu is more than its %llu allocated clusters",
			    (unsigned long long)k->id, (unsigned long long)s,
			    (unsigned long long)m28, (unsigned long long)a20);
		if (m28 != want && s9_unsure(w, s, c)) {
			w->unsure++;
			st->r->unsure28 = true;
			return 0;
		}
		if (st->r->keep && m28 < want)
			keep_one(st, s, want - m28, REFS_CLS_CONT);
		if (m28 != want)
			new_fix(st, &(struct refs_strict_fix){ .cls = REFS_CLS_CONT,
				.dir = k->id, .at = 0x28, .want = want }, 0);
		if (m28 != want && w->bad28++ < S8_LIST_MAX) {
			add(st->r, REFS_STRICT_ERR, "S9", w->fact,
			    "container 0x%llx (cluster 0x%llx): +0x28 %llu, its metadata clusters %llu",
			    (unsigned long long)k->id, (unsigned long long)s,
			    (unsigned long long)m28, (unsigned long long)want);
			refs_strict_at(st->r, &(struct refs_strict_place){
				.cls = REFS_CLS_CONT, .obj = k->id, .num = 0x28,
				.lcn = s, .len = c, .have = m28, .want = want });
		}
		return 0;
	}
	ctl = w->li.control[0] >= s && w->li.control[0] < s + c;
	want = ctl ? (st->vol->vbr.cluster_size == 4096 ? 4 : 1) : 0;
	if (m28 != want)
		new_fix(st, &(struct refs_strict_fix){ .cls = REFS_CLS_CONT,
			.dir = k->id, .at = 0x28, .want = want }, 0);
	if (m28 != want && w->bad28++ < S8_LIST_MAX) {
		add(st->r, REFS_STRICT_ERR, "S9", "F-WR-130",
		    "container 0x%llx (cluster 0x%llx): +0x28 %llu, 3.1 keeps %llu",
		    (unsigned long long)k->id, (unsigned long long)s,
		    (unsigned long long)m28, (unsigned long long)want);
		refs_strict_at(st->r, &(struct refs_strict_place){
			.cls = REFS_CLS_CONT, .obj = k->id, .num = 0x28,
			.lcn = s, .len = c, .have = m28, .want = want });
	}
	return 0;
}

static void s9_check(struct strict *st)
{
	struct s9_walk w = {
		.st = st, .fact = st->ov ? "F-WR-130" : "F-WR-078",
		.live28 = !st->ov || st->ov->live28,
	};
	struct refs_tree t;

	if (st->s8_off || refs_log_find(st->vol, &w.li)) {
		add(st->r, REFS_STRICT_INFO, "S9", w.fact,
		    "container counters not checked: %s",
		    st->s8_why ? st->s8_why : "the log is not found");
		return;
	}
	if (s9_used(&w))
		return;
	global_tree(st->vol, REFS_ROOT_CONTAINER, &t);
	/* only a volume with flag 0x08 can have been 3.1; those of 3.2 have it too */
	if (st->vol->vbr.minor == 4 && st->vol->vbr.flags & VBR_FLAG_OLD_FORM &&
	    refs_tree_iter(&t, s9_from31, &w, NULL))
		w.from31 = true;	/* the walk below reports it */
	if (refs_tree_iter(&t, s9_row, &w, NULL))
		add(st->r, REFS_STRICT_ERR, "S1", "F-CKPT-036",
		    "container table unreadable");
	free(w.used);
	if (w.unsure)
		add(st->r, REFS_STRICT_INFO, "S9", w.fact,
		    "%llu container rows: +0x28 differs from the rule, which is not verified here",
		    (unsigned long long)w.unsure);
	if (w.bad20 > S8_LIST_MAX || w.bad28 > S8_LIST_MAX)
		add(st->r, REFS_STRICT_INFO, "S9", w.fact,
		    "%llu container rows differ in +0x20, %llu in +0x28 (the first %u listed)",
		    (unsigned long long)w.bad20, (unsigned long long)w.bad28,
		    S8_LIST_MAX);
}

/* S16 +0x10: the format reservations in clusters (F-WR-130, C-2) */
static void s16_reserve(struct strict *st)
{
	struct refs_volume *vol = st->vol;
	struct refs_tree t;
	struct refs_page *pg;
	u64 c = vol->vbr.clusters_per_container, v;

	global_tree(vol, REFS_ROOT_CONTAINER, &t);
	if (refs_tree_root(&t, &pg))
		return;
	if (pg->ihdr >= CONT_BLOCK_OFF + CONT_BLOCK_LEN) {
		v = refs_le64(pg->data + CONT_BLOCK_OFF + CONT_BLOCK_RESV);
		/* one more when the first reservation is a flags 0x2 row (H) */
		if (v != st->resv6 * c && v != (st->resv6 + 1) * c)
			add(st->r, REFS_STRICT_WARN, "S16", "F-WR-130",
			    "container table root: block +0x10 0x%llx for %u reserved (flags 0x6) containers of 0x%llx clusters",
			    (unsigned long long)v, st->resv6,
			    (unsigned long long)c);
	}
	refs_page_put(pg);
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
	if (vol->vbr.v1x)
		return refs_strict_v1x_run(vol, r);
	st.nclusters = vol->vbr.clusters;
	st.owned = calloc((st.nclusters + 7) / 8, 1);
	st.data = calloc((st.nclusters + 7) / 8, 1);
	st.meta = calloc((st.nclusters + 7) / 8, 1);
	if (!st.owned || !st.data || !st.meta) {
		free(st.owned);
		free(st.data);
		free(st.meta);
		return -ENOMEM;
	}
	st.ov = refs_strict_ver_get(vol->vbr.minor);
	/*
	 * An upgrade is pending (F-VBR-031, F-WR-012): Windows may have
	 * written the target's tables under the old VBR; the version form and
	 * the counters are not checked, the 3.4 rules apply to the rest
	 */
	if (st.ov && (vol->vbr.flags & VBR_FLAG_UPGRADE)) {
		add(r, REFS_STRICT_INFO, "S18", "F-VBR-031",
		    "version form and file number counters not checked on 3.%u: an upgrade is pending",
		    st.ov->minor);
		st.ov = NULL;
		st.upg_pending = true;
	}
	vol->pc.seen = page_seen;
	vol->pc.seen_ctx = &st;

	if (st.ov) {
		s18_vbr_ckpt(&st);
		s18_schemas(&st);
	}
	check_ckpt(&st);
	check_upgrade(&st);
	check_log(&st);
	check_log_blocks(&st);
	check_cont_roots(&st);
	check_obj_copies(&st);
	check_alloc_table(&st, REFS_ROOT_ALLOC_MEDIUM);
	check_alloc_table(&st, REFS_ROOT_ALLOC_CONTAINER);
	check_alloc_table(&st, REFS_ROOT_ALLOC_SMALL);
	if (st.ov)
		s18_summary(&st);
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
		s18_old_done(&st);
		check_object_ids(&st);
	}
	check_sd(&st);
	if (ret)
		s8_skip(&st, "the directory tree cannot be opened");
	own_tables(&st);
	if (st.ov)
		s18_objects_done(&st);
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
	s19_done(&st);
	if (st.ov)
		s16_reserve(&st);
	if (r->exact)
		check_full_nc(&st);
	/* 3.4: verified on volumes with a clean payload */
	if (st.ov || (vol->vbr.minor == 4 && r->clean))
		s9_check(&st);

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
	free(st.last_name);
	free(st.dc);
	for (i = 0; i < st.nrows; i++)
		free((void *)st.rows[i].bm);
	free(st.rows);
	free(st.owned);
	free(st.meta);
	if (r->keep)
		r->data = st.data;
	else
		free(st.data);
	free(st.leaves);
	return ret;
}

/**
 * refs_strict_free() - release a report's findings
 * @r: the report
 */
void refs_strict_free(struct refs_strict_report *r)
{
	u32 i;

	for (i = 0; i < r->nfix; i++)
		free(r->fix[i].key);
	free(r->fix);
	free(r->f);
	free(r->runs);
	free(r->data);
	memset(r, 0, sizeof(*r));
}
