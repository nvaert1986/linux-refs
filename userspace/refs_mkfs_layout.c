// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_layout.c - the layout of a fresh volume (spec 040 part C,
 * FR-005 to FR-008): a pure function of version, size, cluster size and
 * sector size. The same input always gives the same output.
 *
 * What the facts give (F-WR-066, F-WR-017, F-WR-096):
 *  - containers: the target rounded down to whole 64 MiB; minimum 18 on
 *    every version; at most 3.75 TiB (61,439 containers, Q-094 (3));
 *  - superblocks at 0x1E, clusters - 2, clusters - 3;
 *  - checkpoints: 4 KiB: first = roundup4((T + 3260) div 100), second =
 *    roundup4((12 T + 2880) div 100); 64 KiB: first = (T + 3570) div 100,
 *    second = (12 T + 3170) div 100 (the corrected integer rules of
 *    F-WR-066, V from 960 MiB to 3.75 TiB);
 *  - log length: 3.4 512 MiB below 512 GiB; 3.7 and 3.14 256 MiB below
 *    4 GiB, 512 MiB below 512 GiB; 1 GiB from 512 GiB on;
 *  - log area and control blocks at the sizes Windows was observed at
 *    (F-WR-111, the table of every capture, which extends the two tables of
 *    F-WR-066; typed below by container count);
 *  - table 0x22's container at the sizes F-WR-017 names.
 * Choices that are not facts (the facts say the places are free or follow
 * format's allocation order, F-WR-066, F-WR-079, Q-094 (1)); each is listed
 * here and nowhere else:
 *  - at a size F-WR-111 does not list the control blocks are at 0x30/0x31
 *    (0x27/0x28 at 64 KiB), the log is the first free run of containers
 *    after table 0x22's container, and 3.4 gets the same placement as 3.7
 *    and 3.14 (F-WR-079: the 3.4 page places are not needed). F-WR-111
 *    allows any free place the allocator marks and the logfile rows name
 *    (the driver takes the places from that row, F-LOG-001, F-WR-098);
 *    that Windows accepts places it never chose itself is H, and the
 *    Windows acceptance run (wincheck, spec 040 part J) is what tests it;
 *  - the containers that hold the start of the volume, either checkpoint
 *    and a control block run behind the log are metadata (as on every grid
 *    image); the last container is the tail;
 *  - table 0x22's container is the first free container above 0 (the
 *    documented ones at the sizes of F-WR-017);
 *  - table 0x20's containers are the first free run after the log: two
 *    containers, five on 4 KiB volumes above 32 GiB (F-WR-068 names 2 and 5
 *    for 2 to 10 GiB and 40 GiB; the switch at 32 GiB is ours, the size
 *    where F-WR-096's zone rule changes);
 *  - reserved containers (F-WR-042: two on 3.4, one on 3.7, five on 3.14)
 *    are the first free ones after table 0x20's, and at the start of the
 *    second allocation zone on volumes above 32 GiB (as on the grid's
 *    40 GiB images);
 *  - the container IDs are position + 2 (F-CONT-003: any unique nonzero
 *    value);
 *  - the 0x24 area is never live: the container table pages are placed
 *    like every other page, so on 3.7 too the 0x22 row at 0x24 has no bit
 *    set and table 0x21 alone marks the area as part of the fixed set, the
 *    state F-WR-033 records on 3.4, 3.14, the 10 GiB 3.7 image and a 3.7
 *    volume whose pages left the area (refsutil calls it not leaked).
 *    Marking it in 0x22 without pages there is what Windows' refsutil leak
 *    reported as 12 leaked clusters (0x24 to 0x2F) on our 3.7 volume
 *    (wincheck 2026-12-03).
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_mkfs.h"
#include "refs_mkfs_v1x.h"
#include "refs_wver.h"

#define GIB	0x40000000ULL
#define MIB	0x100000ULL

static u64 round_up(u64 x, u64 y)
{
	return (x + y - 1) / y * y;
}

/*
 * One observed row of F-WR-111 (clusters of that size). 3.7 and 3.14 share
 * the tables: F-WR-111 gives them the same places at every size it lists
 * for both (15 containers is listed for 3.7 only)
 */
struct logrow {
	u64 containers;
	u64 start, end, ctl0, ctl1;
};

/* 4 KiB clusters (F-WR-111); "none" (refused by Windows) is an all-zero row */
static const struct logrow log4_34[] = {
	{ 31, 0x10000, 0x30000, 0x30, 0x31 },
	{ 63, 0x20000, 0x40000, 0x30, 0x31 },	/* F-WR-111 */
	{ 159, 0x8000, 0x28000, 0x30, 0x31 },
	{ 319, 0x10000, 0x30000, 0x30, 0x31 },
	{ 639, 0x1C000, 0x3C000, 0x3C000, 0x3C001 },
	{ 1599, 0x4000, 0x24000, 0x24000, 0x24001 },
	{ 16383, 0x4000, 0x44000, 0x44000, 0x44001 },
	{ 61439, 0x4000, 0x44000, 0x44000, 0x44001 },
};

static const struct logrow log4_37[] = {
	{ 15, 0xC000, 0x1C000, 0x1C000, 0x1C001 },
	{ 31, 0x10000, 0x20000, 0x8000, 0x8001 },
	{ 63, 0x8000, 0x18000, 0x18000, 0x18001 },	/* F-WR-111 */
	{ 159, 0xC000, 0x2C000, 0x2C000, 0x2C001 },
	{ 319, 0x10000, 0x30000, 0x8000, 0x8001 },
	{ 639, 0x1C000, 0x3C000, 0x30, 0x31 },
	{ 1599, 0x8000, 0x28000, 0x30, 0x31 },
	{ 16383, 0x8000, 0x48000, 0x30, 0x31 },
	{ 61439, 0x8000, 0x48000, 0x30, 0x31 },
};

/* 64 KiB clusters (F-WR-066, F-WR-111) */
static const struct logrow log64_34[] = {
	{ 31, 0x1000, 0x3000, 0x27, 0x28 },
	{ 159, 0x800, 0x2800, 0x27, 0x28 },
	{ 639, 0x1C00, 0x3C00, 0x3C00, 0x3C01 },
	{ 1599, 0x400, 0x2400, 0x2400, 0x2401 },
	{ 16383, 0x400, 0x4400, 0x4400, 0x4401 },
	{ 61439, 0x400, 0x4400, 0x4400, 0x4401 },
};

static const struct logrow log64_37[] = {
	{ 15, 0xC00, 0x1C00, 0x1C00, 0x1C01 },
	{ 31, 0x1000, 0x2000, 0x800, 0x801 },
	{ 159, 0xC00, 0x2C00, 0x2C00, 0x2C01 },
	{ 639, 0x1C00, 0x3C00, 0x27, 0x28 },
	{ 1599, 0x800, 0x2800, 0x27, 0x28 },
	{ 16383, 0x800, 0x4800, 0x27, 0x28 },
	{ 61439, 0x800, 0x4800, 0x27, 0x28 },
};

/* Table 0x22's container where F-WR-017 names it (containers -> index) */
struct r22row {
	u64 containers;
	u32 index;
};

static const struct r22row r22_34[] = { { 31, 1 }, { 159, 10 }, { 639, 16 } };
static const struct r22row r22_37[] = { { 15, 2 }, { 31, 1 }, { 159, 2 },
					{ 639, 1 } };

static const struct logrow *log_find(u32 minor, u32 cs, u64 n)
{
	const struct logrow *t;
	size_t cnt, i;

	if (cs == 4096) {
		t = minor == 4 ? log4_34 : log4_37;
		cnt = minor == 4 ? ARRAY_SIZE(log4_34) : ARRAY_SIZE(log4_37);
	} else {
		t = minor == 4 ? log64_34 : log64_37;
		cnt = minor == 4 ? ARRAY_SIZE(log64_34) : ARRAY_SIZE(log64_37);
	}
	for (i = 0; i < cnt; i++)
		if (t[i].containers == n)
			return &t[i];
	return NULL;
}

static int r22_find(u32 minor, u64 n)
{
	const struct r22row *t = minor == 4 ? r22_34 : r22_37;
	size_t cnt = minor == 4 ? ARRAY_SIZE(r22_34) : ARRAY_SIZE(r22_37), i;

	for (i = 0; i < cnt; i++)
		if (t[i].containers == n)
			return t[i].index;
	return -1;
}

/**
 * refs_mkfs_ckpt_places() - the checkpoint LCNs of a volume (F-WR-066)
 * @cluster_size: 4096 or 65536
 * @clusters: the volume's clusters T
 * @first: receives the first checkpoint's LCN
 * @second: receives the second's
 */
void refs_mkfs_ckpt_places(u32 cluster_size, u64 clusters, u64 *first,
			   u64 *second)
{
	if (cluster_size == 4096) {
		*first = round_up((clusters + 3260) / 100, 4);
		*second = round_up((12 * clusters + 2880) / 100, 4);
	} else {
		*first = (clusters + 3570) / 100;
		*second = (12 * clusters + 3170) / 100;
	}
}

/**
 * refs_mkfs_log_bytes() - the length of the log area (F-WR-066)
 * @minor: 4, 7 or 14
 * @volume_bytes: the volume's size
 *
 * Return: bytes.
 */
u64 refs_mkfs_log_bytes(u32 minor, u64 volume_bytes)
{
	if (volume_bytes >= 512 * GIB)
		return GIB;
	if (minor != 4 && volume_bytes < 4 * GIB)
		return 256 * MIB;
	return 512 * MIB;
}

#define TOO_LARGE_1X \
	"too large for ReFS 1.1 and 1.2: the space tables would need a third level, which no known volume has"

/**
 * refs_mkfs_why_text() - what a refusal of the layout means
 * @why: the reason
 *
 * Return: a message for the user, "not supported yet: ..." where a rule is
 * not known (owner decision of 2026-12-02).
 */
const char *refs_mkfs_why_text(enum refs_mkfs_why why)
{
	switch (why) {
	case REFS_MKFS_WHY_NONE:
		return "no reason";
	case REFS_MKFS_WHY_VERSION:
		return "unsupported version";
	case REFS_MKFS_WHY_CLUSTER:
		return "unsupported cluster size";
	case REFS_MKFS_WHY_SECTOR:
		return "unsupported sector size (512 and 4096 only)";
	case REFS_MKFS_WHY_MIN:
		return "the volume is below the minimum size";
	case REFS_MKFS_WHY_MAX:
		return "not supported yet: above 61,439 containers (3,932,096 MiB, Q-094 (3))";
	case REFS_MKFS_WHY_ROOM:
		return "not supported yet: the volume has no room for its special containers";
	case REFS_MKFS_WHY_INTERNAL:
		return "internal error: the allocator refuses the layout";
	case REFS_MKFS_WHY_MAX_OLD:
		return "not supported yet: 3.1 to 3.3 above 1,597 containers (102,208 MiB, M-6)";
	case REFS_MKFS_WHY_MAX_1X:
		return TOO_LARGE_1X;
	}
	return "unknown";
}

/* Containers are marked in cls[]; REFS_ACLS_UNKNOWN is "still free" */
static bool is_free(const u8 *cls, u64 i)
{
	return cls[i] == REFS_ACLS_UNKNOWN;
}

static void mark(u8 *cls, u64 i, enum refs_acls c)
{
	if (is_free(cls, i))
		cls[i] = c;
}

/* first container at or above @from whose next @k are all free; -1: none */
static s64 find_run(const u8 *cls, u64 n, u64 from, u64 k)
{
	u64 i, j;

	for (i = from; i + k <= n; i++) {
		for (j = 0; j < k; j++)
			if (!is_free(cls, i + j))
				break;
		if (j == k)
			return i;
	}
	return -1;
}

/* Reserve up to @count free containers from @from on: the count still missing */
static u32 place_reserved(u8 *cls, u64 n, u64 from, u32 count)
{
	u64 i;

	for (i = from; i < n && count; i++)
		if (is_free(cls, i)) {
			cls[i] = REFS_ACLS_RESERVED;
			count--;
		}
	return count;
}

static u32 reserved_count(u32 minor)
{
	return minor == 4 ? 2 : minor == 7 ? 1 : 5;
}

/* 1.1 and 1.2: refs_mkfs_v1x.c; here only what the callers show */
static int layout_v1x(const struct refs_mkfs_in *in,
		      struct refs_mkfs_layout *out)
{
	enum refs_mkfs_why why = REFS_MKFS_WHY_INTERNAL;
	struct refs_mkfs_v1x_layout *l;
	int i, ret;

	l = calloc(1, sizeof(*l));
	if (!l)
		return -ENOMEM;
	ret = refs_mkfs_v1x_layout(in, l, &why);
	if (ret) {
		refs_mkfs_v1x_layout_free(l);
		free(l);
		out->why = why;
		return ret;
	}
	out->v1x = l;
	out->al.minor = in->minor;
	out->al.cluster_size = in->cluster_size;
	out->volume_bytes = l->nblocks * REFS_V1X_BLOCK_SIZE;
	out->target_bytes = in->target_bytes;
	out->sector_size = in->sector_size;
	for (i = 0; i < 3; i++)
		out->supb[i] = l->sb[i];
	return 0;
}

/**
 * refs_mkfs_layout_compute() - compute the layout of a fresh volume
 * @in: version, target size, cluster and sector size
 * @out: the layout; release with refs_mkfs_layout_free()
 *
 * No I/O. On a refusal @out->why says why and nothing is allocated.
 *
 * Return: 0, -ENOTSUP for a version, cluster size, sector size or a
 * volume above 3.75 TiB the rules are not known for, -ERANGE below the
 * minimum size, -ENOSPC when the special containers do not fit, -EINVAL
 * when the allocator's own layout check refuses the result, -ENOMEM.
 */
int refs_mkfs_layout_compute(const struct refs_mkfs_in *in,
			     struct refs_mkfs_layout *out)
{
	struct refs_alloc_layout *al = &out->al;
	struct refs_azone z[REFS_AZONE_MAX];
	const struct logrow *row;
	enum refs_mkfs_why why;
	u64 n, c, t, i, log_len, ls, le;
	u32 nz, nr20, min, left;
	u64 *cid;
	u8 *cls;
	s64 r;
	int r22;

	memset(out, 0, sizeof(*out));
	/* 3.1, 3.2, 3.3: the rules of F-WR-103 (spec 047, refs_mkfs_old.c) */
	if (refs_mkfs_is_old(in->minor)) {
		int ret = refs_mkfs_layout_old(in, out);

		if (!ret && out->old.h & REFS_MKFS_H_SIZE) {
			refs_mkfs_layout_free(out);
			memset(out, 0, sizeof(*out));
			out->why = REFS_MKFS_WHY_MAX_OLD;
			return -ENOTSUP;
		}
		return ret;
	}
	if (refs_wver_rf1x(in->minor))
		return layout_v1x(in, out);
	if (in->minor != 4 && in->minor != 7 && in->minor != 14) {
		why = REFS_MKFS_WHY_VERSION;
		goto refuse_notsup;
	}
	if (in->cluster_size != 4096 && in->cluster_size != 65536) {
		why = REFS_MKFS_WHY_CLUSTER;
		goto refuse_notsup;
	}
	if (in->sector_size != 512 && in->sector_size != 4096) {
		why = REFS_MKFS_WHY_SECTOR;
		goto refuse_notsup;
	}
	n = in->target_bytes / REFS_MKFS_CONT_BYTES;
	min = in->min_containers ? in->min_containers : REFS_MKFS_MIN_CONT;
	if (n < min) {
		out->why = REFS_MKFS_WHY_MIN;
		return -ERANGE;
	}
	if (n > REFS_MKFS_MAX_CONT) {
		why = REFS_MKFS_WHY_MAX;
		goto refuse_notsup;
	}
	c = REFS_MKFS_CONT_BYTES / in->cluster_size;
	t = n * c;
	out->mem = calloc(n, sizeof(u64) + sizeof(u8));
	if (!out->mem)
		return -ENOMEM;
	cid = out->mem;
	cls = (u8 *)(cid + n);

	al->minor = in->minor;
	al->cluster_size = in->cluster_size;
	al->clusters = t;
	al->part_clusters = in->target_bytes / in->cluster_size;
	al->cont_clusters = c;
	al->ncont = n;
	refs_mkfs_ckpt_places(in->cluster_size, t, &al->ckpt[0], &al->ckpt[1]);
	out->volume_bytes = t * in->cluster_size;
	out->target_bytes = in->target_bytes;
	out->sector_size = in->sector_size;
	out->supb[0] = REFS_SUPB_LCN;
	out->supb[1] = t - REFS_SUPB_BACKUP1_FROM_END;
	out->supb[2] = t - REFS_SUPB_BACKUP2_FROM_END;

	/* the containers every volume has: the start, the checkpoints, the tail */
	cls[0] = REFS_ACLS_META;
	cls[n - 1] = REFS_ACLS_TAIL;
	mark(cls, al->ckpt[0] / c, REFS_ACLS_META);
	mark(cls, al->ckpt[1] / c, REFS_ACLS_META);

	/* the log area and the control blocks */
	row = log_find(in->minor, in->cluster_size, n);
	log_len = refs_mkfs_log_bytes(in->minor, out->volume_bytes) /
		  REFS_MKFS_CONT_BYTES;
	r22 = r22_find(in->minor, n);
	if (row) {
		out->from_table = true;
		al->log_start = row->start;
		al->log_end = row->end;
		al->ctl[0] = row->ctl0;
		al->ctl[1] = row->ctl1;
		ls = al->log_start / c;
		le = al->log_end / c;
		for (i = ls; i < le; i++) {
			if (i >= n || !is_free(cls, i))
				goto noroom;
			cls[i] = REFS_ACLS_LOG;
		}
		mark(cls, al->ctl[0] / c, REFS_ACLS_META);
		if (r22 < 0 || (u64)r22 >= n || !is_free(cls, r22))
			r22 = -1;
		if (r22 < 0) {
			r = find_run(cls, n, 1, 1);
			if (r < 0)
				goto noroom;
			r22 = r;
		}
		cls[r22] = REFS_ACLS_OWN22;
	} else {
		if (in->cluster_size == 4096) {
			al->ctl[0] = 0x30;
			al->ctl[1] = 0x31;
		} else {
			al->ctl[0] = 0x27;
			al->ctl[1] = 0x28;
		}
		r = find_run(cls, n, 1, 1);
		if (r < 0)
			goto noroom;
		r22 = r;
		cls[r22] = REFS_ACLS_OWN22;
		r = find_run(cls, n, 1, log_len);
		if (r < 0)
			goto noroom;
		ls = r;
		le = ls + log_len;
		for (i = ls; i < le; i++)
			cls[i] = REFS_ACLS_LOG;
		al->log_start = ls * c;
		al->log_end = le * c;
	}
	al->r22 = (u64)r22 * c;
	al->area24_live = false;	/* F-WR-033, see the head of the file */

	/* table 0x20's own containers, right after the log */
	nr20 = in->cluster_size == 4096 && out->volume_bytes > 32 * GIB ? 5 : 2;
	r = find_run(cls, n, le, nr20);
	if (r < 0)
		r = find_run(cls, n, 1, nr20);
	if (r < 0)
		goto noroom;
	for (i = 0; i < nr20; i++) {
		cls[r + i] = REFS_ACLS_OWN20;
		al->r20[i] = (r + i) * c;
	}
	al->nr20 = nr20;

	/* the reserved containers */
	if (out->volume_bytes > 32 * GIB) {
		if (refs_alloc_zones(in->cluster_size, t, c, z, &nz) || nz < 2)
			goto noroom;
		i = z[1].start / c;
	} else {
		i = r + nr20;
	}
	/* the rest from the start, never more than the version's count */
	left = place_reserved(cls, n, i, reserved_count(in->minor));
	if (left && place_reserved(cls, n, 1, left))
		goto noroom;

	for (i = 0; i < n; i++) {
		cid[i] = i + 2;
		if (cls[i] == REFS_ACLS_UNKNOWN)
			cls[i] = REFS_ACLS_DATA;
	}
	al->cid = cid;
	al->cls = cls;
	if (refs_alloc_layout_check(al, NULL)) {
		out->why = REFS_MKFS_WHY_INTERNAL;
		goto fail;
	}
	return 0;

noroom:
	out->why = REFS_MKFS_WHY_ROOM;
fail:
	why = out->why;
	free(out->mem);
	memset(out, 0, sizeof(*out));
	out->why = why;
	return why == REFS_MKFS_WHY_INTERNAL ? -EINVAL : -ENOSPC;

refuse_notsup:
	out->why = why;
	return -ENOTSUP;
}

/**
 * refs_mkfs_layout_free() - release a layout
 * @l: the layout
 */
void refs_mkfs_layout_free(struct refs_mkfs_layout *l)
{
	if (l->v1x)
		refs_mkfs_v1x_layout_free(l->v1x);
	free(l->v1x);
	l->v1x = NULL;
	free(l->mem);
	l->mem = NULL;
	l->al.cid = NULL;
	l->al.cls = NULL;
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

/* The plan of a 1.x volume, in blocks of 16 KiB */
static void text_v1x(struct tw *t, const struct refs_mkfs_layout *l)
{
	static const char *const name[REFS_MKFS_V1X_PAGES] = {
		"object-table", "parent-table", "schema-table", "object-0x500",
		"object-0x600", "object-0x520", "object-0x530",
	};
	static const char *const tab[REFS_W1X_TABS] = { "0x0e", "0x0d", "0x0c" };
	const struct refs_mkfs_v1x_layout *v = l->v1x;
	int i;

	tw_put(t, "version 1.%u\n", v->vkey == REFS_WVER_11 ? 1 : 2);
	tw_put(t, "cluster-size %u\n", l->al.cluster_size);
	tw_put(t, "sector-size %u\n", l->sector_size);
	tw_put(t, "volume-bytes %llu\n", (unsigned long long)l->volume_bytes);
	tw_put(t, "blocks 0x%llx\n", (unsigned long long)v->nblocks);
	tw_put(t, "superblocks 0x%llx 0x%llx 0x%llx\n",
	       (unsigned long long)v->sb[0], (unsigned long long)v->sb[1],
	       (unsigned long long)v->sb[2]);
	tw_put(t, "checkpoints 0x%llx 0x%llx\n", (unsigned long long)v->ck[0],
	       (unsigned long long)v->ck[1]);
	tw_put(t, "reserve 0x%llx 0x%llx\n", (unsigned long long)v->reserve,
	       (unsigned long long)(v->reserve + v->nreserve));
	for (i = 0; i < REFS_W1X_TABS; i++) {
		tw_put(t, "table-%s 0x%llx rows %u", tab[i],
		       (unsigned long long)v->root[i], v->al.tab[i].n);
		if (v->nleaf[i])
			tw_put(t, " leaves %u at 0x%llx", v->nleaf[i],
			       (unsigned long long)v->leaf[i]);
		tw_put(t, "\n");
	}
	for (i = 0; i < REFS_MKFS_V1X_PAGES; i++)
		tw_put(t, "%s 0x%llx\n", name[i],
		       (unsigned long long)v->page[i]);
	tw_put(t, "upcase 0x%llx\n", (unsigned long long)v->upcase);
	tw_put(t, "stream-0x540 0x%llx\n", (unsigned long long)v->stream);
}

/**
 * refs_mkfs_layout_text() - the layout as text, for -n
 * @l: the layout
 * @out: buffer
 * @len: its size
 *
 * One line per field in a fixed order; the tests compare it with a golden
 * text. Container classes are listed as runs.
 *
 * Return: 0, -ENOSPC when the text does not fit.
 */
int refs_mkfs_layout_text(const struct refs_mkfs_layout *l, char *out,
			  size_t len)
{
	const struct refs_alloc_layout *al = &l->al;
	struct tw t = { .out = out, .len = len };
	u32 i, j;

	if (l->is_old)
		return refs_mkfs_layout_old_text(l, out, len);
	if (!len)
		return -ENOSPC;
	out[0] = 0;
	if (l->v1x) {
		text_v1x(&t, l);
		return t.err;
	}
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
	tw_put(&t, "table-0x20");
	for (i = 0; i < al->nr20; i++)
		tw_put(&t, " 0x%llx", (unsigned long long)al->r20[i]);
	tw_put(&t, "\n");
	tw_put(&t, "table-0x22 0x%llx\n", (unsigned long long)al->r22);
	tw_put(&t, "area-0x24 %s\n", al->area24_live ? "live" : "dead");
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
