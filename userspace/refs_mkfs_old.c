// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_old.c - the layout of a fresh ReFS 3.1, 3.2 or 3.3 volume
 * (spec 047 plan block B): a pure function of version, size and cluster
 * size, by the rules of F-WR-103 "Per-size layout" and F-WR-130 "Reserved
 * containers". Userspace only.
 *
 * The rules (C = clusters per 64 MiB container, T = the volume's clusters,
 * ck1/ck2 the checkpoint places of F-WR-066, ru = round up to C):
 *  - tables 0x22 then 0x20 cover one run of clusters from 0x24: 0x22's first
 *    row (0x24, 0xC) (64 KiB (0x24, 0x3)), then rows to a total of 10,304
 *    clusters (64 KiB 704), then 0x20's rows to ru4(T div 200 + 64) (64 KiB
 *    T div 1000 + 64); the gaps are the ck1 slot and, on 3.3, the control
 *    block slot (0x30 to 0x33, 64 KiB 0x27/0x28); rows are cut at container
 *    boundaries; E is the end of 0x20's run;
 *  - the log is the first run of log-length div C free containers, where
 *    container 0, the containers the runs touch and those of ck1 and ck2
 *    are taken;
 *  - 3.1/3.2: the control blocks right after the log end, unless the
 *    container at the log end is a reserved one: then at E (F-WR-103 M-6
 *    (1), corrected 2026-12-13; the older reading by ck2 is wrong at 5 GiB);
 *    3.3: 0x30/0x31 (64 KiB 0x27/0x28) up to 20 GiB, and from 40 GiB on
 *    right after the log, the runs after 0x22's first row then starting 4
 *    clusters (64 KiB 2) after the first control block and only that first
 *    row counting for the log's place; 3.3 at 30 GiB with 4 KiB clusters
 *    (477 containers) is a third form, copied from its one capture
 *    (F-WR-103 M-6 (2));
 *  - P = ru(T x 70 / 1000) (3.1, 3.2) or M = ru(T x 30 / 1000) (3.3), the
 *    integer division first;
 *  - the reserved containers: their places are H between the captured sizes
 *    (F-WR-103 M-6 (4): no rule fits every capture), so at a captured size
 *    they are the capture's (old_caps[]) and elsewhere the test build uses
 *    the F-WR-130 candidate: the first wholly free container at or after P
 *    or M, then (3.1/3.2: after the control blocks are placed) the lowest
 *    wholly free container, one reservation when they are the same.
 *
 * What is H (FR-008) is recorded per item in old.h, never refused here: the
 * tool refuses it in the shipped build (refs_mkfs_ready_layout()). Choices
 * where an item is H (the test build only): the 3.1/3.2 64 KiB log is 64
 * MiB below 10 GiB; 3.3 keeps its control blocks at 0x30/0x31 (0x27/0x28)
 * below 40 GiB; the reserved containers by the candidate above.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_util.h"
#include "refs_wver.h"

#define OLD_22_FIRST		0x24	/* F-WR-103: 0x22's first row */
#define OLD_22_TOTAL_4K		10304
#define OLD_22_TOTAL_64K	704
#define OLD_CTL_4K		0x30	/* 3.3 (F-WR-103) */
#define OLD_CTL_64K		0x27
#define OLD_LOG_31_4K		0x10000	/* 256 MiB */
#define OLD_LOG_31_64K_SMALL	0x400	/* 64 MiB at 1 and 2 GiB */
#define OLD_LOG_31_64K		0x1000	/* 256 MiB from 10 GiB */
#define OLD_LOG_33_4K		0x20000	/* 512 MiB */
#define OLD_LOG_33_64K		0x2000
/* 3.3 puts its control blocks behind the log from 40 GiB on (637 containers) */
#define OLD_33_LARGE		637
/*
 * 3.3 keeps them at 0x30/0x31 (0x27/0x28) up to 20 GiB (317 containers:
 * EXP-799 at 4 KiB, EXP-835 at 64 KiB); at 4 KiB 30 GiB (477 containers,
 * EXP-834) has the third form; the other sizes between are H (M-6 (2))
 */
#define OLD_33_SMALL_MAX	317
#define OLD_33_30G		477
/*
 * 3.1/3.2 at 64 KiB: 64 MiB of log up to 5 GiB (79 containers, EXP-830,
 * EXP-833), 256 MiB from 10 GiB (159); H between (M-6 (3))
 */
#define OLD_31_64K_LOG_SMALL_MAX	79
#define OLD_31_64K_LOG_MAX_FROM		159
/*
 * Above 100 GiB (H, never made): 3.3 1 GiB of log from 1 TiB on (16,381
 * containers), 3.1/3.2 2 GiB at 4 KiB from 1 TiB and at 64 KiB at 3.75 TiB
 * (61,437 containers)
 */
#define OLD_1T			16381
#define OLD_375T		61437

#define OLD_V12		0x6	/* bits 1 << minor: 3.1 and 3.2 */
#define OLD_V1		0x2
#define OLD_V3		0x8

/**
 * struct old_cap - the reserved containers of Windows' own format at one
 *	captured size (F-WR-103 "Per-size layout" M-6 (4), F-WR-130 "Reserved
 *	containers")
 * @minors: 1 << minor of the versions captured at this size
 * @cs64: 64 KiB clusters
 * @n: the volume's containers
 * @resv: the container index of each reservation
 * @nresv: 1 or 2
 * @two: the first reservation is a flags 0x2 row that the container table
 *	root's +0x10 still counts (F-WR-130's exception: EXP-517, 518, 728 and
 *	their 3.2 twins 530, 531, 736)
 *
 * The places are values read from the captures named (Windows' formats are
 * deterministic per size, F-WR-127 "Where format puts its pages"); between
 * them no rule fits every capture, so a shipped build makes only these
 * sizes.
 */
struct old_cap {
	u8 minors;
	bool cs64;
	u16 n;
	u16 resv[2];
	u8 nresv;
	bool two;
};

static const struct old_cap old_caps[] = {
	/* 3.1 and 3.2, 4 KiB */
	{ OLD_V12, false, 10, { 6 }, 1, false },	/* EXP-638, 639 */
	{ OLD_V12, false, 11, { 6 }, 1, false },	/* EXP-516, 529 */
	{ OLD_V12, false, 15, { 6 }, 1, false },	/* EXP-510, 523 */
	{ OLD_V12, false, 19, { 1, 7 }, 2, true },	/* EXP-517, 530 */
	{ OLD_V12, false, 23, { 1, 7 }, 2, true },	/* EXP-518, 531 */
	{ OLD_V12, false, 31, { 1, 8 }, 2, false },	/* EXP-405, 422, 511, 524 */
	{ OLD_V12, false, 79, { 6 }, 1, false },	/* EXP-828, 831 */
	{ OLD_V12, false, 159, { 7, 12 }, 2, false },	/* EXP-512, 525, 800 */
	{ OLD_V1, false, 317, { 9, 23 }, 2, false },	/* EXP-798 */
	{ OLD_V12, false, 477, { 10, 34 }, 2, false },	/* EXP-829, 832 */
	{ OLD_V12, false, 637, { 4, 45 }, 2, false },	/* EXP-727, 735, 802 */
	{ OLD_V12, false, 1597, { 14, 112 }, 2, true },	/* EXP-728, 736 */
	/* 3.1 and 3.2, 64 KiB */
	{ OLD_V12, true, 15, { 3 }, 1, false },	/* EXP-513, 526 */
	{ OLD_V12, true, 31, { 4 }, 1, false },	/* EXP-514, 527, 596, 606 */
	{ OLD_V12, true, 79, { 3, 6 }, 2, false },	/* EXP-830, 833 */
	{ OLD_V12, true, 159, { 7, 12 }, 2, false },	/* EXP-515, 528 */
	{ OLD_V12, true, 637, { 7, 45 }, 2, false },	/* EXP-731, 739 */
	{ OLD_V12, true, 1597, { 8, 112 }, 2, false },	/* EXP-732, 740 */
	/* 3.3, 4 KiB */
	{ OLD_V3, false, 14, { 10 }, 1, false },	/* EXP-640 */
	{ OLD_V3, false, 15, { 10 }, 1, false },	/* EXP-536 */
	{ OLD_V3, false, 19, { 1 }, 1, false },	/* EXP-543 */
	{ OLD_V3, false, 23, { 1 }, 1, false },	/* EXP-544 */
	{ OLD_V3, false, 31, { 1 }, 1, false },	/* EXP-439, 537 */
	{ OLD_V3, false, 159, { 10 }, 1, false },	/* EXP-538, 801 */
	{ OLD_V3, false, 317, { 12 }, 1, false },	/* EXP-799 */
	{ OLD_V3, false, 477, { 2, 15 }, 2, false },	/* EXP-834 */
	{ OLD_V3, false, 637, { 1, 20 }, 2, false },	/* EXP-743, 803 */
	{ OLD_V3, false, 1597, { 18, 48 }, 2, false },	/* EXP-744 */
	/* 3.3, 64 KiB */
	{ OLD_V3, true, 15, { 10 }, 1, false },	/* EXP-539 */
	{ OLD_V3, true, 31, { 1 }, 1, false },		/* EXP-540, 616 */
	{ OLD_V3, true, 159, { 10 }, 1, false },	/* EXP-541 */
	{ OLD_V3, true, 317, { 2, 12 }, 2, false },	/* EXP-835 */
	{ OLD_V3, true, 637, { 1, 20 }, 2, false },	/* EXP-747 */
	{ OLD_V3, true, 1597, { 12, 48 }, 2, false },	/* EXP-748 */
};

static const struct old_cap *old_cap_find(u32 minor, bool cs64, u64 n)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(old_caps); i++)
		if (old_caps[i].minors & (1 << minor) &&
		    old_caps[i].cs64 == cs64 && old_caps[i].n == n)
			return &old_caps[i];
	return NULL;
}

/**
 * refs_mkfs_old_sizes() - the captured sizes of a version, as text
 * @minor: 1, 2 or 3
 * @cluster_size: 4096 or 65536
 * @out: buffer, "10, 11, ... containers" (MiB in brackets)
 * @len: its size
 *
 * The only sizes where every item of the layout is V (spec 047 FR-008).
 */
void refs_mkfs_old_sizes(u32 minor, u32 cluster_size, char *out, size_t len)
{
	bool cs64 = cluster_size == 65536;
	size_t i, used = 0;
	int w;

	if (!len)
		return;
	out[0] = 0;
	for (i = 0; i < ARRAY_SIZE(old_caps); i++) {
		if (!(old_caps[i].minors & (1 << minor)) ||
		    old_caps[i].cs64 != cs64)
			continue;
		w = snprintf(out + used, len - used, "%s%u MiB",
			     used ? ", " : "", old_caps[i].n * 64U);
		if (w < 0 || (size_t)w >= len - used) {
			out[used] = 0;	/* whole entries only */
			return;
		}
		used += w;
	}
}

/**
 * refs_mkfs_is_old() - a version of spec 047
 * @minor: the minor version
 *
 * Return: true for 3.1, 3.2 and 3.3.
 */
bool refs_mkfs_is_old(u32 minor)
{
	return minor >= 1 && minor <= 3;
}

/**
 * refs_mkfs_min_cont() - the smallest volume of a version in containers
 * @minor: the minor version
 *
 * Return: 8 on 1.1 and 1.2 (F-WR-088; there a unit of size, no container),
 * 10 on 3.1 and 3.2, 14 on 3.3 (F-WR-089), 18 on the others (F-WR-066).
 */
u32 refs_mkfs_min_cont(u32 minor)
{
	if (refs_wver_rf1x(minor))
		return REFS_MKFS_MIN_CONT_1X;
	if (minor == 1 || minor == 2)
		return REFS_MKFS_MIN_CONT_31;
	if (minor == 3)
		return REFS_MKFS_MIN_CONT_33;
	return REFS_MKFS_MIN_CONT;
}

/**
 * refs_mkfs_old_gaps() - the open gaps that keep a version from a shipped
 *	build (spec 047 FR-023)
 * @minor: 1, 2 or 3
 *
 * Return: the gap IDs, or NULL when none is open.
 */
const char *refs_mkfs_old_gaps(u32 minor)
{
	/*
	 * Nothing is open since 2026-12-14: M-4, M-5, M-9, M-10 and M-7 (1)
	 * (F-WR-127 "Where format puts its pages": Server 2016, 1703 and 1709
	 * accept format pages placed first fit).
	 */
	(void)minor;
	return NULL;
}

struct lay {
	u32 minor;
	u64 c;		/* clusters per container */
	u64 t;
	u64 n;		/* containers */
	u32 cpp;	/* clusters per page: 4, 1 */
	u64 ck[2];
	u64 skip[3][2];	/* clusters the runs go around */
	u32 nskip;
	struct refs_mkfs_old *o;
};

static void add_skip(struct lay *y, u64 s, u64 len)
{
	y->skip[y->nskip][0] = s;
	y->skip[y->nskip][1] = s + len;
	y->nskip++;
}

/* Lay @total clusters from *@cur into rows, around the skips, cut per container */
static int lay_rows(struct lay *y, struct refs_mkfs_run *rows, u32 *n, u64 *cur,
		    u64 total)
{
	while (total) {
		u64 end = (*cur / y->c + 1) * y->c, len;
		u32 i;

		for (i = 0; i < y->nskip; i++) {
			if (*cur >= y->skip[i][0] && *cur < y->skip[i][1]) {
				*cur = y->skip[i][1];
				break;
			}
		}
		if (i < y->nskip)
			continue;
		for (i = 0; i < y->nskip; i++)
			if (y->skip[i][0] > *cur && y->skip[i][0] < end)
				end = y->skip[i][0];
		len = end - *cur < total ? end - *cur : total;
		if (*n >= REFS_MKFS_OLD_RUNS || *cur + len > y->t)
			return -ENOSPC;
		rows[*n].start = *cur;
		rows[*n].len = len;
		(*n)++;
		*cur += len;
		total -= len;
	}
	return 0;
}

static void taken_by_rows(u8 *taken, const struct lay *y,
			  const struct refs_mkfs_run *r, u32 n)
{
	u32 i;
	u64 k;

	for (i = 0; i < n; i++)
		for (k = r[i].start / y->c; k <= (r[i].start + r[i].len - 1) / y->c;
		     k++)
			taken[k] = 1;
}

/* First run of @k free containers from 1 on; -1 for none */
static s64 first_free(const u8 *taken, u64 n, u64 k)
{
	u64 i, j;

	for (i = 1; i + k <= n; i++) {
		for (j = 0; j < k && !taken[i + j]; j++)
			;
		if (j == k)
			return i;
	}
	return -1;
}

static u64 ru(u64 x, u64 to)
{
	return (x + to - 1) / to * to;
}

/*
 * 3.1/3.2: the control blocks right after the log end, unless the container
 * there is reserved: then at E (F-WR-103 M-6 (1), V on 55 of 55 captures)
 */
static void ctl_old(const struct lay *y, struct refs_alloc_layout *al,
		    const struct refs_mkfs_old *o, u8 *taken, u64 ctlrun)
{
	bool at_e = false;
	u32 i;

	for (i = 0; i < o->nresv; i++)
		if (o->resv[i] == al->log_end)
			at_e = true;
	al->ctl[0] = at_e ? o->band_end : al->log_end;
	al->ctl[1] = al->ctl[0] + 1;
	taken[al->ctl[0] / y->c] = 1;
	taken[(al->ctl[0] + ctlrun - 1) / y->c] = 1;
}

/*
 * 3.3 at 30 GiB with 4 KiB clusters (477 containers, T 0x774000): the runs
 * of its one capture (F-WR-103 M-6 (2), EXP-834): table 0x20 from 0x30 to
 * 0x414C, the log, the control blocks at 0x34000, table 0x22's second row
 * from 0x34004 to 0x36838 and table 0x20 on to 0x3C000; rows cut at
 * container boundaries
 */
#define OLD_30G_CTL	0x34000
static const struct refs_mkfs_run old_30g_20[] = {
	{ 0x30, 0x3FD0 }, { 0x4000, 0x14C },
	{ 0x36838, 0x17C8 }, { 0x38000, 0x4000 },
};

static const struct refs_mkfs_run old_30g_22 = { 0x34004, 0x2834 };

/**
 * refs_mkfs_layout_old() - the layout of a 3.1, 3.2 or 3.3 volume
 * @in: version, target size, cluster and sector size; @in->min_containers 0
 *	for the version's minimum
 * @out: the layout; release with refs_mkfs_layout_free()
 *
 * Computes any size from the minimum to 3.75 TiB (the unit test checks the
 * 1 TiB example of F-WR-103); what is H at the size is set in
 * @out->old.h, a size above 100 GiB has REFS_MKFS_H_SIZE.
 *
 * Return: 0, -ENOTSUP for another version, cluster or sector size or a
 * volume above 3.75 TiB, -ERANGE below the minimum, -ENOSPC when the log
 * finds no room, -ENOMEM.
 */
int refs_mkfs_layout_old(const struct refs_mkfs_in *in,
			 struct refs_mkfs_layout *out)
{
	struct refs_alloc_layout *al = &out->al;
	struct refs_mkfs_old *o = &out->old;
	bool v4k = in->cluster_size == 4096, large, form30;
	const struct old_cap *cap;
	struct lay y = {};
	u64 cur, nlog, total20, ctlrun, i, z;
	s64 a, b, ls;
	u8 *taken, *cls;
	u64 *cid;
	u32 min;

	memset(out, 0, sizeof(*out));
	if (!refs_mkfs_is_old(in->minor)) {
		out->why = REFS_MKFS_WHY_VERSION;
		return -ENOTSUP;
	}
	if (in->cluster_size != 4096 && in->cluster_size != 65536) {
		out->why = REFS_MKFS_WHY_CLUSTER;
		return -ENOTSUP;
	}
	if (in->sector_size != 512 && in->sector_size != 4096) {
		out->why = REFS_MKFS_WHY_SECTOR;
		return -ENOTSUP;
	}
	y.n = in->target_bytes / REFS_MKFS_CONT_BYTES;
	min = in->min_containers ? in->min_containers :
	      refs_mkfs_min_cont(in->minor);
	if (y.n < min) {
		out->why = REFS_MKFS_WHY_MIN;
		return -ERANGE;
	}
	if (y.n > REFS_MKFS_MAX_CONT) {
		out->why = REFS_MKFS_WHY_MAX;
		return -ENOTSUP;
	}
	y.minor = in->minor;
	y.c = REFS_MKFS_CONT_BYTES / in->cluster_size;
	y.t = y.n * y.c;
	y.cpp = v4k ? 4 : 1;
	y.o = o;
	out->is_old = true;
	out->mem = calloc(y.n, sizeof(u64) + 2 * sizeof(u8));
	if (!out->mem)
		return -ENOMEM;
	cid = out->mem;
	cls = (u8 *)(cid + y.n);
	taken = cls + y.n;

	al->minor = in->minor;
	al->cluster_size = in->cluster_size;
	al->clusters = y.t;
	al->part_clusters = in->target_bytes / in->cluster_size;
	al->cont_clusters = y.c;
	al->ncont = y.n;
	refs_mkfs_ckpt_places(in->cluster_size, y.t, &al->ckpt[0], &al->ckpt[1]);
	y.ck[0] = al->ckpt[0];
	y.ck[1] = al->ckpt[1];
	out->volume_bytes = y.t * in->cluster_size;
	out->target_bytes = in->target_bytes;
	out->sector_size = in->sector_size;
	out->supb[0] = REFS_SUPB_LCN;
	out->supb[1] = y.t - REFS_SUPB_BACKUP1_FROM_END;
	out->supb[2] = y.t - REFS_SUPB_BACKUP2_FROM_END;
	if (y.n > REFS_MKFS_MAX_CONT_OLD)
		o->h |= REFS_MKFS_H_SIZE;

	/* the log length (F-WR-103 "Log size", FR-008) */
	if (in->minor == 3) {
		nlog = v4k ? OLD_LOG_33_4K : OLD_LOG_33_64K;
		if (y.n >= OLD_1T)
			nlog *= 2;
	} else if (v4k) {
		nlog = y.n >= OLD_1T ? 8 * OLD_LOG_31_4K : OLD_LOG_31_4K;
	} else if (y.n >= OLD_375T) {
		nlog = 8 * OLD_LOG_31_64K;
	} else {
		nlog = y.n >= OLD_31_64K_LOG_MAX_FROM ? OLD_LOG_31_64K :
		       OLD_LOG_31_64K_SMALL;
		if (y.n > OLD_31_64K_LOG_SMALL_MAX &&
		    y.n < OLD_31_64K_LOG_MAX_FROM)
			o->h |= REFS_MKFS_H_LOG;
	}
	/* which of the three 3.3 forms (FR-008, F-WR-103 M-6 (2)) */
	large = in->minor == 3 && y.n >= OLD_33_LARGE;
	form30 = in->minor == 3 && v4k && y.n == OLD_33_30G;
	if (in->minor == 3 && y.n > OLD_33_SMALL_MAX && !large && !form30)
		o->h |= REFS_MKFS_H_CTL;
	cap = old_cap_find(in->minor, !v4k, y.n);
	if (!cap)
		o->h |= REFS_MKFS_H_RESV;

	/* table 0x22's first row, the slots the runs go around */
	o->r22[0].start = OLD_22_FIRST;
	o->r22[0].len = 3 * (u64)y.cpp;
	o->n22 = 1;
	add_skip(&y, y.ck[0], y.cpp);
	add_skip(&y, y.ck[1], y.cpp);
	total20 = v4k ? ru(y.t / 200 + 64, 4) : y.t / 1000 + 64;
	ctlrun = v4k ? 4 : 2;
	taken[0] = 1;
	taken[y.ck[0] / y.c] = 1;
	taken[y.ck[1] / y.c] = 1;
	taken[y.n - 1] = 1;	/* the tail: the backup superblocks */

	if (form30) {
		/* EXP-834, F-WR-103: 0x20 from 0x30 to 0x414C before the log */
		memcpy(o->r20, old_30g_20, sizeof(old_30g_20));
		o->n20 = 2;
		taken_by_rows(taken, &y, o->r20, o->n20);
	} else if (!large) {
		cur = OLD_22_FIRST + o->r22[0].len;
		if (in->minor == 3) {
			add_skip(&y, v4k ? OLD_CTL_4K : OLD_CTL_64K, ctlrun);
			al->ctl[0] = v4k ? OLD_CTL_4K : OLD_CTL_64K;
			al->ctl[1] = al->ctl[0] + 1;
		}
		if (lay_rows(&y, o->r22, &o->n22, &cur,
			     (v4k ? OLD_22_TOTAL_4K : OLD_22_TOTAL_64K) -
			     o->r22[0].len) ||
		    lay_rows(&y, o->r20, &o->n20, &cur, total20))
			goto noroom;
		o->band_end = cur;
		taken_by_rows(taken, &y, o->r22, o->n22);
		taken_by_rows(taken, &y, o->r20, o->n20);
	}
	ls = first_free(taken, y.n, nlog / y.c);
	if (ls < 0)
		goto noroom;
	al->log_start = (u64)ls * y.c;
	al->log_end = al->log_start + nlog;
	for (i = (u64)ls; i < (u64)ls + nlog / y.c; i++)
		taken[i] = 1;
	if (form30) {
		/* then the control blocks, 0x22's second row and 0x20's rest */
		if (al->log_end != OLD_30G_CTL)
			goto noroom;
		al->ctl[0] = OLD_30G_CTL;
		al->ctl[1] = OLD_30G_CTL + 1;
		o->r22[1] = old_30g_22;
		o->n22 = 2;
		memcpy(o->r20 + 2, old_30g_20 + 2, 2 * sizeof(old_30g_20[0]));
		o->n20 = 4;
		o->band_end = o->r20[3].start + o->r20[3].len;
		taken_by_rows(taken, &y, o->r22, o->n22);
		taken_by_rows(taken, &y, o->r20, o->n20);
	} else if (large) {
		al->ctl[0] = al->log_end;
		al->ctl[1] = al->log_end + 1;
		cur = al->ctl[0] + ctlrun;
		if (lay_rows(&y, o->r22, &o->n22, &cur,
			     (v4k ? OLD_22_TOTAL_4K : OLD_22_TOTAL_64K) -
			     o->r22[0].len) ||
		    lay_rows(&y, o->r20, &o->n20, &cur, total20))
			goto noroom;
		o->band_end = cur;
		taken_by_rows(taken, &y, o->r22, o->n22);
		taken_by_rows(taken, &y, o->r20, o->n20);
	}

	/*
	 * The reservations and, on 3.1/3.2, the control blocks: right after
	 * the log unless the container there is reserved, then at E (F-WR-103
	 * M-6 (1)). A captured size takes the capture's places; elsewhere the
	 * candidate of the file head (H, the test build only).
	 */
	o->zone = ru(y.t * (in->minor == 3 ? 30 : 70) / 1000, y.c);
	z = o->zone / y.c;
	if (cap) {
		for (i = 0; i < cap->nresv; i++)
			o->resv[o->nresv++] = (u64)cap->resv[i] * y.c;
		o->resv0_two = cap->two;
		if (in->minor != 3)
			ctl_old(&y, al, o, taken, ctlrun);
	} else {
		for (b = -1, i = z ? z : 1; i < y.n; i++)
			if (!taken[i]) {
				b = i;
				break;
			}
		if (b >= 0)
			o->resv[o->nresv++] = (u64)b * y.c;
		if (in->minor != 3)
			ctl_old(&y, al, o, taken, ctlrun);
		a = first_free(taken, y.n, 1);
		if (a >= 0 && a != b)
			o->resv[o->nresv++] = (u64)a * y.c;
	}
	taken[al->ctl[0] / y.c] = 1;
	taken[(al->ctl[0] + ctlrun - 1) / y.c] = 1;
	for (i = 0; i < o->nresv; i++)
		if (o->resv[i] >= y.t || taken[o->resv[i] / y.c])
			goto noroom;

	/* the container classes and IDs (F-CONT-003: any unique nonzero ID) */
	for (i = 0; i < y.n; i++) {
		cid[i] = i + 2;
		if (i == y.n - 1)
			cls[i] = REFS_ACLS_TAIL;
		else if (i * y.c >= al->log_start && i * y.c < al->log_end)
			cls[i] = REFS_ACLS_LOG;
		else if (taken[i])
			cls[i] = REFS_ACLS_META;
		else
			cls[i] = REFS_ACLS_DATA;
	}
	for (i = 0; i < o->nresv; i++)
		cls[o->resv[i] / y.c] = REFS_ACLS_RESERVED;
	al->cid = cid;
	al->cls = cls;
	return 0;

noroom:
	free(out->mem);
	memset(out, 0, sizeof(*out));
	out->why = REFS_MKFS_WHY_ROOM;
	return -ENOSPC;
}

/* a text under construction: the first error sticks */
struct tw {
	char *out;
	size_t len;
	size_t used;
	int err;
};

static void tw_put(struct tw *t, const char *fmt, ...) __printf(2, 3);

static void tw_put(struct tw *t, const char *fmt, ...)
{
	va_list ap;
	int w;

	if (t->err)
		return;
	va_start(ap, fmt);
	w = vsnprintf(t->out + t->used, t->len - t->used, fmt, ap);
	va_end(ap);
	if (w < 0 || (size_t)w >= t->len - t->used)
		t->err = -ENOSPC;
	else
		t->used += w;
}

static void tw_runs(struct tw *t, const char *name,
		    const struct refs_mkfs_run *r, u32 n)
{
	u32 i;

	tw_put(t, "%s", name);
	for (i = 0; i < n; i++)
		tw_put(t, " 0x%llx+0x%llx", (unsigned long long)r[i].start,
		       (unsigned long long)r[i].len);
	tw_put(t, "\n");
}

/**
 * refs_mkfs_layout_old_text() - the layout of 3.1 to 3.3 as text, for -n
 * @l: the layout
 * @out: buffer
 * @len: its size
 *
 * Return: 0, -ENOSPC when the text does not fit.
 */
int refs_mkfs_layout_old_text(const struct refs_mkfs_layout *l, char *out,
			      size_t len)
{
	const struct refs_alloc_layout *al = &l->al;
	const struct refs_mkfs_old *o = &l->old;
	struct tw t = { .out = out, .len = len };
	u32 i, j;

	if (!len)
		return -ENOSPC;
	out[0] = 0;
	tw_put(&t, "version 3.%u\n", al->minor);
	tw_put(&t, "cluster-size %u\n", al->cluster_size);
	tw_put(&t, "sector-size %u\n", l->sector_size);
	tw_put(&t, "containers %u\n", al->ncont);
	tw_put(&t, "volume-bytes %llu\n", (unsigned long long)l->volume_bytes);
	tw_put(&t, "clusters 0x%llx\n", (unsigned long long)al->clusters);
	tw_put(&t, "superblocks 0x%llx 0x%llx 0x%llx\n",
	       (unsigned long long)l->supb[0], (unsigned long long)l->supb[1],
	       (unsigned long long)l->supb[2]);
	tw_put(&t, "checkpoints 0x%llx 0x%llx\n", (unsigned long long)al->ckpt[0],
	       (unsigned long long)al->ckpt[1]);
	tw_put(&t, "log 0x%llx 0x%llx\n", (unsigned long long)al->log_start,
	       (unsigned long long)al->log_end);
	tw_put(&t, "control 0x%llx 0x%llx\n", (unsigned long long)al->ctl[0],
	       (unsigned long long)al->ctl[1]);
	tw_runs(&t, "table-0x22", o->r22, o->n22);
	tw_runs(&t, "table-0x20", o->r20, o->n20);
	tw_put(&t, "band-end 0x%llx\n", (unsigned long long)o->band_end);
	tw_put(&t, "data-start 0x%llx\n", (unsigned long long)o->zone);
	tw_put(&t, "reserved");
	for (i = 0; i < o->nresv; i++)
		tw_put(&t, " 0x%llx", (unsigned long long)o->resv[i]);
	tw_put(&t, "\n");
	tw_put(&t, "h-items 0x%x\n", o->h);
	for (i = 0; i < al->ncont; i = j) {
		for (j = i; j < al->ncont && al->cls[j] == al->cls[i]; j++)
			;
		if (al->cls[i] == REFS_ACLS_DATA)
			continue;
		tw_put(&t, "class %u-%u %s\n", i, j - 1,
		       refs_acls_name((enum refs_acls)al->cls[i]));
	}
	return t.err;
}

/*
 * ---- the allocator of a 3.1 to 3.3 format (spec 047 plan block C) ----
 *
 * The facts (F-WR-089, F-WR-103, F-WR-127, F-WR-130): tables 0x22 and 0x20
 * own their runs, which table 0x21 marks used as a whole; their rows carry
 * a bit for each cluster of a page format wrote there (format writes the
 * rest of the runs never); the container table pages and table 0x22's own
 * go into 0x22's run, the pages of tables 0x20 and 0x21 into 0x20's, every
 * other page into table 0x21's space (as the page kinds of the 2.0 writer,
 * refs_wtx_kind()). Table 0x21 has no row for the log and for full
 * containers, a flags 0x6 row (no bitmap, free = C) for each reserved
 * container, an all-free row without bitmap for each run of wholly free
 * containers (free 0xFFFF when long) and a bitmap row for every other
 * container (F-WR-130 "Coverage"). Row format +0x15 = 1 in all three
 * tables; the padding of the first 0x22 row is set to the end of the u32,
 * all other padding clear (C-4).
 *
 * Test values (MKFSTEST only, each with its gap): the page places inside
 * the runs and in table 0x21's space are first fit (M-7 (1)); +0x16 of the
 * rows is 7 on the first 0x22 row, 0xA on a bitmap row with a page and 1
 * elsewhere (F-WR-130: "keep Windows' value", meaning H); container +0x28
 * on 3.2 and 3.3 counts the run clusters but the first 0x22 row, the pages
 * outside the runs and the log control blocks (M-9, 049 C-6).
 */
#define OA_FLAG_BITMAP		0x1	/* F-WR-016 */
#define OA_FLAG_WHOLE		0x2
#define OA_FLAG_RESV		0x6	/* F-WR-125 Q-110 (3), F-WR-130 */
#define OA_ROW_HDR		0x18
#define OA_FREE_MAX		0xFFFF
#define OA_AREA_LEN		512
#define OA_R6_BYTES		0x500000ULL	/* R6 0x500 at 4 KiB (F-WR-130) */
#define OA_CONT_TOP_4K		0x7FFFFFFFFF00ULL
#define OA_CONT_TOP_64K		0x7FFFFFFFFFF00ULL

static bool ob(const u8 *b, u64 i)
{
	return b[i / 8] & (1 << (i % 8));
}

static void oset(u8 *b, u64 s, u64 n)
{
	u64 i;

	for (i = s; i < s + n; i++)
		b[i / 8] |= 1 << (i % 8);
}

static u64 ocount(const u8 *b, u64 s, u64 n)
{
	u64 i, k = 0;

	for (i = s; i < s + n; i++)
		k += ob(b, i);
	return k;
}

static u64 ctl_run(const struct refs_mkfs_oalloc *oa)
{
	return oa->c == 0x4000 ? REFS_FIXED_CTL_BYTES / 4096 : 1;
}

/**
 * refs_mkfs_oalloc_init() - the allocator of a fresh 3.1 to 3.3 volume
 * @oa: the allocator, overwritten
 * @l: the layout (refs_mkfs_layout_old())
 *
 * Marks the fixed set in table 0x21's bits: clusters 0 to 0x23, the runs
 * of tables 0x22 and 0x20, the checkpoint slots, the control block run
 * and the last four clusters (F-WR-033, F-WR-089).
 *
 * Return: 0, -EINVAL, -ENOMEM.
 */
int refs_mkfs_oalloc_init(struct refs_mkfs_oalloc *oa,
			  const struct refs_mkfs_layout *l)
{
	const struct refs_mkfs_old *o = &l->old;
	u32 i;

	memset(oa, 0, sizeof(*oa));
	if (!l->is_old)
		return -EINVAL;
	oa->l = l;
	oa->t = l->al.clusters;
	oa->c = l->al.cont_clusters;
	oa->cpp = l->al.cluster_size == 4096 ? 4 : 1;
	oa->used = calloc((oa->t + 7) / 8, 1);
	oa->pg = calloc((oa->t + 7) / 8, 1);
	if (!oa->used || !oa->pg) {
		refs_mkfs_oalloc_free(oa);
		return -ENOMEM;
	}
	oset(oa->used, 0, REFS_FIXED_LOW);
	for (i = 0; i < o->n22; i++)
		oset(oa->used, o->r22[i].start, o->r22[i].len);
	for (i = 0; i < o->n20; i++)
		oset(oa->used, o->r20[i].start, o->r20[i].len);
	for (i = 0; i < 2; i++)
		oset(oa->used, l->al.ckpt[i], oa->cpp);
	oset(oa->used, l->al.ctl[0], ctl_run(oa));
	oset(oa->used, l->al.ctl[1], 1);
	oset(oa->used, oa->t - REFS_FIXED_TAIL, REFS_FIXED_TAIL);
	return 0;
}

/**
 * refs_mkfs_oalloc_free() - release the allocator
 * @oa: the allocator
 */
void refs_mkfs_oalloc_free(struct refs_mkfs_oalloc *oa)
{
	free(oa->used);
	free(oa->pg);
	memset(oa, 0, sizeof(*oa));
}

static bool in_log(const struct refs_mkfs_oalloc *oa, u64 lcn)
{
	return lcn >= oa->l->al.log_start && lcn < oa->l->al.log_end;
}

/* The place of @n clusters at @lcn: virtual unless of kind PAGE_CONT */
static void place(const struct refs_mkfs_oalloc *oa, enum refs_walloc_kind k,
		  u64 lcn, struct refs_walloc_place *pl)
{
	u64 ci = lcn / oa->c;

	pl->lcn = lcn;
	pl->n = oa->cpp;
	pl->vlcn = k == REFS_WA_PAGE_CONT ? lcn :
		   oa->l->al.cid[ci] * 2 * oa->c + (lcn - ci * oa->c);
}

/* First fit of a page in rows @r (from row @from on) */
static int take_run(struct refs_mkfs_oalloc *oa, const struct refs_mkfs_run *r,
		    u32 n, u32 from, u64 *lcn)
{
	u32 i;
	u64 s, k;

	for (i = from; i < n; i++)
		for (s = r[i].start; s + oa->cpp <= r[i].start + r[i].len;
		     s++) {
			for (k = 0; k < oa->cpp && !ob(oa->pg, s + k); k++)
				;
			if (k == oa->cpp) {
				oset(oa->pg, s, oa->cpp);
				*lcn = s;
				return 0;
			}
			s += k;
		}
	return -ENOSPC;
}

/* First fit of @need free clusters in a metadata container of table 0x21 */
static int take_meta(struct refs_mkfs_oalloc *oa, u64 need, u64 *lcn)
{
	const u8 *cls = oa->l->al.cls;
	u64 ci, s, k;

	for (ci = 0; ci < oa->l->al.ncont; ci++) {
		if (cls[ci] != REFS_ACLS_META)
			continue;
		for (s = ci * oa->c; s + need <= (ci + 1) * oa->c; s++) {
			for (k = 0; k < need && !ob(oa->used, s + k) &&
			     !in_log(oa, s + k); k++)
				;
			if (k == need) {
				*lcn = s;
				return 0;
			}
			s += k;
		}
	}
	return -ENOSPC;
}

/**
 * refs_mkfs_oalloc_take() - the place of one page
 * @oa: the allocator
 * @k: what the page is for (refs_wtx_kind())
 * @pl: receives the place
 *
 * Return: 0, -ENOSPC.
 */
int refs_mkfs_oalloc_take(struct refs_mkfs_oalloc *oa, enum refs_walloc_kind k,
			  struct refs_walloc_place *pl)
{
	const struct refs_mkfs_old *o = &oa->l->old;
	u64 lcn;
	int ret;

	switch (k) {
	case REFS_WA_PAGE_CONT:
		/* not the first row at 0x24: its bits stay clear (F-WR-130) */
		ret = take_run(oa, o->r22, o->n22, 1, &lcn);
		break;
	case REFS_WA_PAGE_ALLOC:
		ret = take_run(oa, o->r20, o->n20, 0, &lcn);
		break;
	default:
		ret = take_meta(oa, oa->cpp, &lcn);
		if (!ret) {
			oset(oa->used, lcn, oa->cpp);
			oset(oa->pg, lcn, oa->cpp);
			oa->pages_out += oa->cpp;
		}
		break;
	}
	if (!ret)
		place(oa, k, lcn, pl);
	return ret;
}

/**
 * refs_mkfs_oalloc_take_spaced() - places of pages a fixed distance apart
 * @oa: the allocator
 * @n: how many pages
 * @stride: clusters from one page to the next (8 at 4 KiB, 2 at 64 KiB:
 *	the leaf pages of the 3.1/3.2 records, F-WR-127)
 * @pl: receives @n places, ordinary pages
 *
 * Return: 0, -ENOSPC.
 */
int refs_mkfs_oalloc_take_spaced(struct refs_mkfs_oalloc *oa, u32 n,
				 u32 stride, struct refs_walloc_place *pl)
{
	u64 lcn;
	u32 i;
	int ret;

	if (!n || stride < oa->cpp)
		return -EINVAL;
	ret = take_meta(oa, (u64)(n - 1) * stride + oa->cpp, &lcn);
	if (ret)
		return ret;
	for (i = 0; i < n; i++) {
		oset(oa->used, lcn + (u64)i * stride, oa->cpp);
		oset(oa->pg, lcn + (u64)i * stride, oa->cpp);
		oa->pages_out += oa->cpp;
		place(oa, REFS_WA_PAGE, lcn + (u64)i * stride, &pl[i]);
	}
	return 0;
}

/* ---- the rows ---- */

struct emitter {
	struct refs_aemit *out;
	u32 cap;
	u32 used;
	u32 blobcap;
	u64 free;
};

/* One row: key and value header, an optional bitmap of @len bits */
static int emit_row(struct emitter *e, u64 start, u64 len, u16 flags,
		    const u8 *bits, u64 bit0, bool pad32, u16 nc)
{
	u32 bl = bits ? (u32)(((len + 63) / 64) * 8) : 0;
	u32 vl = OA_ROW_HDR + bl;
	struct refs_aemit_row *r;
	u64 i, set = 0, free;
	u8 *v;

	if (e->out->n == e->cap || e->used + vl > e->blobcap)
		return -ENOSPC;
	v = e->out->blob + e->used;
	memset(v, 0, vl);
	refs_put_le64(v, start);
	refs_put_le64(v + 8, len);
	if (bits) {
		for (i = 0; i < len; i++)
			if (ob(bits, bit0 + i)) {
				v[OA_ROW_HDR + i / 8] |= 1 << (i % 8);
				set++;
			}
		if (pad32)
			for (i = len; i < (len + 31) / 32 * 32 && i < 8ULL * bl; i++)
				v[OA_ROW_HDR + i / 8] |= 1 << (i % 8);
		free = len - set;
	} else {
		free = len;	/* all free: a used range has no row */
	}
	/* the summary counts what is free, the row at most 0xFFFF (F-WR-016) */
	e->free += free;
	refs_put_le16(v + 0x10, (u16)(free > OA_FREE_MAX ? OA_FREE_MAX : free));
	refs_put_le16(v + 0x12, flags);
	v[0x14] = bits ? OA_ROW_HDR : 0;
	v[0x15] = 1;
	refs_put_le16(v + 0x16, nc);
	r = &e->out->row[e->out->n++];
	refs_put_le64(r->key, start);
	refs_put_le64(r->key + 8, len);
	r->val = v;
	r->vlen = vl;
	e->used += vl;
	return 0;
}

static int emit_init(struct emitter *e, struct refs_aemit *out, u32 rows,
		     u32 blob)
{
	memset(out, 0, sizeof(*out));
	memset(e, 0, sizeof(*e));
	out->row = refs_zalloc((size_t)rows * sizeof(*out->row));
	out->blob = refs_zalloc(blob);
	if (!out->row || !out->blob) {
		refs_alloc_emit_release(out);
		return -ENOMEM;
	}
	e->out = out;
	e->cap = rows;
	e->blobcap = blob;
	return 0;
}

static int emit_runs(struct refs_mkfs_oalloc *oa, const struct refs_mkfs_run *r,
		     u32 n, bool first22, struct refs_aemit *out)
{
	struct emitter e;
	u64 total = 0;
	u32 i;
	int ret;

	ret = emit_init(&e, out, n ? n : 1, n * (OA_ROW_HDR + 2048 + 8));
	for (i = 0; !ret && i < n; i++) {
		bool any = ocount(oa->pg, r[i].start, r[i].len);

		ret = emit_row(&e, r[i].start, r[i].len, OA_FLAG_BITMAP, oa->pg,
			       r[i].start, first22 && !i,
			       first22 && !i ? 7 : any ? 0xA : 1);
		total += r[i].len;
	}
	if (ret) {
		refs_alloc_emit_release(out);
		return ret;
	}
	out->area_len = OA_AREA_LEN;
	refs_put_le64(out->area + 0x08, total);
	refs_put_le64(out->area + 0x10, e.free);
	return 0;
}

static bool is_resv(const struct refs_mkfs_oalloc *oa, u64 ci)
{
	return oa->l->al.cls[ci] == REFS_ACLS_RESERVED;
}

/*
 * R5: partition clusters / 250, rounded down to a 16 KiB page at 4 KiB and
 * not rounded at 64 KiB (F-WR-130), at least 256 MiB (F-WR-096)
 */
#define OA_R5_MIN_BYTES		0x10000000ULL

static u64 r5_old(const struct refs_mkfs_layout *l)
{
	u64 r5 = l->al.part_clusters / 250, min;

	if (l->al.cluster_size == 4096)
		r5 -= r5 % 4;
	min = OA_R5_MIN_BYTES / l->al.cluster_size;
	return r5 > min ? r5 : min;
}

/* Table 0x21: per container, the coverage rule of F-WR-130 */
static int emit_21(struct refs_mkfs_oalloc *oa, struct refs_aemit *out)
{
	const struct refs_mkfs_layout *l = oa->l;
	u64 ci = 0, n = l->al.ncont, meta = 0, z = l->old.zone;
	struct emitter e;
	u32 i;
	int ret;

	ret = emit_init(&e, out, (u32)n + 1,
			(u32)n * (OA_ROW_HDR + 2048 + 8));
	while (!ret && ci < n) {
		u64 s = ci * oa->c, set = ocount(oa->used, s, oa->c), cj;

		if (in_log(oa, s) || set == oa->c) {
			ci++;
			continue;
		}
		if (is_resv(oa, ci)) {
			/* F-WR-130's exception: a flags 0x2 row, still counted */
			bool two = l->old.resv0_two && s == l->old.resv[0];

			ret = emit_row(&e, s, oa->c,
				       two ? OA_FLAG_WHOLE : OA_FLAG_RESV, NULL, 0,
				       false, 1);
			ci++;
			continue;
		}
		if (!set) {
			for (cj = ci + 1; cj < n && !is_resv(oa, cj) &&
			     !in_log(oa, cj * oa->c) &&
			     !ocount(oa->used, cj * oa->c, oa->c); cj++)
				;
			ret = emit_row(&e, s, (cj - ci) * oa->c, OA_FLAG_WHOLE,
				       NULL, 0, false, 1);
			ci = cj;
			continue;
		}
		ret = emit_row(&e, s, oa->c, OA_FLAG_BITMAP, oa->used, s, false,
			       ocount(oa->pg, s, oa->c) ? 0xA : 1);
		ci++;
	}
	if (ret) {
		refs_alloc_emit_release(out);
		return ret;
	}
	/* the summary (F-WR-103, F-WR-130 "Allocator summaries") */
	meta = l->al.log_end - l->al.log_start + oa->pages_out;
	for (i = 0; i < l->old.n22; i++)
		meta += l->old.r22[i].len;
	for (i = 0; i < l->old.n20; i++)
		meta += l->old.r20[i].len;
	out->area_len = OA_AREA_LEN;
	refs_put_le64(out->area + 0x08, oa->t);
	refs_put_le64(out->area + 0x10, e.free);
	refs_put_le64(out->area + 0x20, meta);
	refs_put_le64(out->area + REFS_AAREA_R5, r5_old(l));
	refs_put_le64(out->area + REFS_AAREA_R6,
		      OA_R6_BYTES / l->al.cluster_size);
	if (l->al.minor == 3) {
		u8 *zl = out->area + REFS_AAREA_ZONES;

		refs_put_le64(out->area, 1);
		refs_put_le64(zl + 8, z);
		refs_put_le16(zl + 16, 0x011);
		refs_put_le64(zl + REFS_AZONE_SIZE, z);
		refs_put_le64(zl + REFS_AZONE_SIZE + 8, oa->t - z);
		refs_put_le16(zl + REFS_AZONE_SIZE + 16, 0x012);
	} else {
		refs_put_le64(out->area + 0x40, z);
	}
	return 0;
}

/**
 * refs_mkfs_oalloc_emit() - the rows and root area of an allocator table
 * @oa: the allocator, after every page was taken
 * @table: 0x20, 0x21 or 0x22
 * @out: filled; release with refs_alloc_emit_release()
 *
 * Return: 0, -EINVAL, -ENOMEM, -ENOSPC.
 */
int refs_mkfs_oalloc_emit(struct refs_mkfs_oalloc *oa, u64 table,
			  struct refs_aemit *out)
{
	const struct refs_mkfs_old *o = &oa->l->old;

	if (table == 0x22)
		return emit_runs(oa, o->r22, o->n22, true, out);
	if (table == 0x20)
		return emit_runs(oa, o->r20, o->n20, false, out);
	if (table == 0x21)
		return emit_21(oa, out);
	return -EINVAL;
}

/* ---- the container table ---- */

static bool rows_touch(const struct refs_mkfs_run *r, u32 n, u32 from, u64 s,
		       u64 len)
{
	u32 i;

	for (i = from; i < n; i++)
		if (r[i].start < s + len && s < r[i].start + r[i].len)
			return true;
	return false;
}

static u64 rows_in(const struct refs_mkfs_run *r, u32 n, u32 from, u64 s,
		   u64 len)
{
	u64 k = 0;
	u32 i;

	for (i = from; i < n; i++) {
		u64 lo = r[i].start > s ? r[i].start : s;
		u64 hi = r[i].start + r[i].len < s + len ?
			 r[i].start + r[i].len : s + len;

		if (lo < hi)
			k += hi - lo;
	}
	return k;
}

/* +0x14 of a container row at format (F-WR-130 "Container rows") */
static u32 cont_state(const struct refs_mkfs_oalloc *oa, u64 ci)
{
	const struct refs_mkfs_layout *l = oa->l;
	const struct refs_mkfs_old *o = &l->old;
	u64 s = ci * oa->c, c = oa->c;
	bool r20 = rows_touch(o->r20, o->n20, 0, s, c);
	bool r22 = rows_touch(o->r22, o->n22, 0, s, c);
	bool ck = (l->al.ckpt[0] >= s && l->al.ckpt[0] < s + c) ||
		  (l->al.ckpt[1] >= s && l->al.ckpt[1] < s + c);
	bool ctl = l->al.ctl[0] >= s && l->al.ctl[0] < s + c;

	if (l->al.minor == 3 && is_resv(oa, ci))
		return 0x0040;
	if (r20)
		return r22 || ck || ctl || !ci ? 0x0201 : 0x0200;
	if (in_log(oa, s) || ck || ctl || r22 || !ci || ci == l->al.ncont - 1)
		return 0x0001;
	return 0;
}

/* Allocated clusters of a container by table 0x21 (a range without a row is used) */
static u64 cont_alloc(const struct refs_mkfs_oalloc *oa, u64 ci)
{
	u64 s = ci * oa->c, set = ocount(oa->used, s, oa->c);

	if (in_log(oa, s) || set == oa->c)
		return oa->c;
	return is_resv(oa, ci) ? 0 : set;
}

static u64 cont_meta(const struct refs_mkfs_oalloc *oa, u64 ci)
{
	const struct refs_mkfs_layout *l = oa->l;
	const struct refs_mkfs_old *o = &l->old;
	u64 s = ci * oa->c, c = oa->c, k = 0, x;

	if (l->al.minor == 1)	/* fixed (F-WR-130 C-1) */
		return l->al.ctl[0] >= s && l->al.ctl[0] < s + c ?
		       (c == 0x4000 ? 4 : 1) : 0;
	if (in_log(oa, s))
		return c;
	/* M-9 test value (049 C-6) */
	k = rows_in(o->r22, o->n22, 1, s, c) + rows_in(o->r20, o->n20, 0, s, c);
	for (x = s; x < s + c; x++)
		if (ob(oa->pg, x) && !rows_touch(o->r22, o->n22, 0, x, 1) &&
		    !rows_touch(o->r20, o->n20, 0, x, 1))
			k++;
	if (l->al.ctl[0] >= s && l->al.ctl[0] < s + c)
		k += c == 0x4000 ? ctl_run(oa) : 2;
	return k;
}

/**
 * refs_mkfs_oalloc_cont_rows() - the rows of the container table
 * @oa: the allocator, after every page was taken
 * @vlen: the row value length (0xA0 at 4 KiB, 0xE0 at 64 KiB, F-CONT-010)
 * @rows: receives the row array, one row per container
 * @blob: receives the values
 *
 * Key and value start: the ID and 0x100000000 (F-CONT-002); +0x10 u32 1,
 * +0x14 the state, +0x20 the allocated clusters and +0x28 the metadata
 * clusters (F-WR-130); +0x18 the clusters, +0x4C one range, the range at
 * the end (F-CONT-006 to F-CONT-010).
 *
 * Return: 0, -ENOMEM.
 */
int refs_mkfs_oalloc_cont_rows(struct refs_mkfs_oalloc *oa, u32 vlen,
			       struct refs_row **rows, u8 **blob)
{
	u64 n = oa->l->al.ncont, i;
	struct refs_row *r = calloc(n, sizeof(*r));
	u8 *b = calloc(n, vlen);

	if (!r || !b) {
		free(r);
		free(b);
		return -ENOMEM;
	}
	for (i = 0; i < n; i++) {
		u8 *v = b + i * vlen;

		refs_put_le64(v, oa->l->al.cid[i]);
		refs_put_le64(v + 8, 0x100000000ULL);
		refs_put_le32(v + 0x10, 1);
		refs_put_le32(v + 0x14, cont_state(oa, i));
		refs_put_le64(v + 0x18, oa->c);
		refs_put_le64(v + 0x20, cont_alloc(oa, i));
		refs_put_le64(v + 0x28, cont_meta(oa, i));
		refs_put_le32(v + 0x4C, 1);
		refs_put_le64(v + vlen - 16, i * oa->c);
		refs_put_le64(v + vlen - 8, oa->c);
		r[i].key = v;
		r[i].key_len = 16;
		r[i].val = v;
		r[i].val_len = vlen;
	}
	*rows = r;
	*blob = b;
	return 0;
}

/**
 * refs_mkfs_oalloc_cont_area() - the root data block of the container table
 * @oa: the allocator
 * @area: receives @len bytes
 * @len: at least 0xC8
 *
 * F-WR-130 (C-2): +0x00 the highest container ID (row count + 1), +0x08
 * 0x7FFFFFFFFF00 (64 KiB 0x7FFFFFFFFFF00), +0x10 the reservations times
 * C, +0x28 the flags word (0 on 3.1 and 3.2, 7 on 3.3), all else 0.
 */
void refs_mkfs_oalloc_cont_area(const struct refs_mkfs_oalloc *oa, u8 *area,
				u32 len)
{
	u64 hi = 0, i;

	memset(area, 0, len);
	if (len < 0xC8)
		return;
	for (i = 0; i < oa->l->al.ncont; i++)
		if (oa->l->al.cid[i] > hi)
			hi = oa->l->al.cid[i];
	refs_put_le64(area, hi);
	refs_put_le64(area + 0x08, oa->c == 0x4000 ? OA_CONT_TOP_4K :
		      OA_CONT_TOP_64K);
	refs_put_le64(area + 0x10, oa->l->old.nresv * oa->c);
	refs_put_le64(area + 0x28, oa->l->al.minor == 3 ? 7 : 0);
}
