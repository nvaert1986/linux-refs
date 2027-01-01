// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_v1x.c - the layout of an empty ReFS 1.1 or 1.2 volume (spec 059
 * FR-002 to FR-005; F-WR-088, F-WR-092, F-V1X-025, F-V1X-059, F-V1X-068).
 * Pure computation, no I/O.
 *
 * Choices that are not format facts:
 *  - the reserve of table 0x0C is one piece at every size: at block 0x28 when
 *    it ends below 0x1000, else at 0x1000. Windows does exactly this on 1.2 up
 *    to 1 TiB and on 1.1 up to 40 GiB, and varies above (F-V1X-068);
 *  - a table with more rows than one page takes has leaves of LEAF_ROWS rows,
 *    the pages in a row behind the roots (the split points are free);
 *  - the page clocks and places of older page versions Windows leaves behind
 *    are not imitated.
 */
#include <errno.h>
#include <string.h>

#include "refs_mkfs_v1x.h"
#include "refs_util.h"
#include "refs_wver.h"

#define BLOCK			16384u
#define RANGE			0x1000u		/* 64 MiB: a row of 0x0D */
#define CLUSTER			4u
#define SPAN_0E			0x100000u	/* 16 GiB: a row of 0x0E */
#define ROW_0C_MAX		1024u
#define FIXED_END		0x28u		/* blocks 0 to 0x27: 0x0C's first row */
#define ROOT_0E			0x22u
#define BEHIND			40u		/* the pages behind the reserve */
/* Rows of full length in a root page (F-V1X-068), and what a leaf gets */
#define ROOT_ROWS_0E		150u
#define ROOT_ROWS		79u
#define LEAF_ROWS		64u
/*
 * Children in a root page: a child row has 0x10 + 0x10 + 0x18 bytes and a u32
 * in the key index; rounded down from what the page holds. More would need
 * level 2, which no fact describes for these tables (F-V1X-059 (d))
 */
#define ROOT_CHILDREN		240u

static u64 min_u64(u64 a, u64 b)
{
	return a < b ? a : b;
}

static void set(u8 *bm, u32 bit)
{
	bm[bit / 8] |= 1u << (bit % 8);
}

static bool isset(const u8 *bm, u32 bit)
{
	return bm[bit / 8] >> (bit % 8) & 1;
}

/* A row at the end of a table; rows are added in the order of their start */
static struct refs_w1x_arow *add_row(struct refs_w1x_atab *t, u64 start,
				     u32 bits)
{
	struct refs_w1x_arow *r;

	if (t->n == t->cap) {
		u32 cap = t->cap ? 2 * t->cap : 64;

		r = refs_zalloc(cap * sizeof(*r));
		if (!r)
			return NULL;
		if (t->n)
			memcpy(r, t->rows, t->n * sizeof(*r));
		refs_free(t->rows);
		t->rows = r;
		t->cap = cap;
	}
	r = &t->rows[t->n];
	memset(r, 0, sizeof(*r));
	r->bm = refs_zalloc((bits + 63) / 64 * 8);
	if (!r->bm)
		return NULL;
	r->start = start;
	r->bits = bits;
	t->n++;
	return r;
}

static int add_full(struct refs_w1x_atab *t, u64 start, u32 bits)
{
	struct refs_w1x_arow *r = add_row(t, start, bits);
	u32 i;

	for (i = 0; r && i < bits; i++)
		set(r->bm, i);
	return r ? 0 : -ENOMEM;
}

/* Table 0x0D: @len blocks from @start are in use; ranges may come twice */
static int use(struct refs_w1x_atab *t, u64 start, u64 len)
{
	u64 b;

	for (b = start; b < start + len; b += CLUSTER) {
		u64 range = b - b % RANGE;
		struct refs_w1x_arow *r = NULL;
		u32 i;

		/* the caller comes in order, but for the low pages: look back */
		for (i = t->n; !r && i > 0; i--)
			if (t->rows[i - 1].start == range)
				r = &t->rows[i - 1];
		if (!r)
			r = add_row(t, range, RANGE / CLUSTER);
		if (!r)
			return -ENOMEM;
		set(r->bm, (b - range) / CLUSTER);
	}
	return 0;
}

static void count_clear(struct refs_w1x_atab *t)
{
	u32 i, from, run;

	for (i = 0; i < t->n; i++)
		refs_w1x_bm_words(t->rows[i].bm, t->rows[i].bits,
				  &t->rows[i].clear, &from, &run);
}

/* Table 0x0C: the fixed blocks, the reserve, the checkpoints, the last cluster */
static int runs(struct refs_mkfs_v1x_layout *l)
{
	struct refs_w1x_atab *t = &l->al.tab[REFS_W1X_0C];
	struct refs_w1x_arow *r;
	u64 at = l->reserve, end = l->reserve + l->nreserve;
	int ret;
	u32 i;

	r = add_row(t, 0, FIXED_END);
	if (!r)
		return -ENOMEM;
	for (i = 0; i < FIXED_END; i++)
		if (i != 0x20 && i != 0x21)
			set(r->bm, i);
	for (; at < end; at += r->bits) {
		r = add_row(t, at, min_u64(end - at, ROW_0C_MAX));
		if (!r)
			return -ENOMEM;
	}
	ret = add_full(t, l->ck[0] - l->ck[0] % CLUSTER, CLUSTER);
	if (!ret)
		ret = add_full(t, l->ck[1] - l->ck[1] % CLUSTER, CLUSTER);
	if (!ret)
		ret = add_full(t, l->nblocks - CLUSTER, CLUSTER);
	return ret;
}

/* Table 0x0D: the clusters of the runs, of the tables and of the streams */
static int clusters(struct refs_mkfs_v1x_layout *l)
{
	struct refs_w1x_atab *t = &l->al.tab[REFS_W1X_0D];
	const struct refs_w1x_atab *c = &l->al.tab[REFS_W1X_0C];
	u64 behind = l->reserve + l->nreserve;
	int ret = 0;
	u32 i;

	/* the first row and the reserve; then what lies behind it */
	for (i = 0; !ret && i < c->n && c->rows[i].start < behind; i++)
		ret = use(t, c->rows[i].start, c->rows[i].bits);
	for (i = 0; !ret && i < REFS_MKFS_V1X_PAGES; i++)
		if (l->page[i] && l->page[i] < behind)
			ret = use(t, l->page[i], 1);
	for (i = 0; !ret && i < REFS_MKFS_V1X_PAGES; i++)
		if (l->page[i] >= behind)
			ret = use(t, l->page[i], 1);
	if (!ret)
		ret = use(t, l->upcase, REFS_MKFS_V1X_UPCASE_LEN);
	if (!ret)
		ret = use(t, l->stream, REFS_MKFS_V1X_STREAM_LEN);
	for (i = 0; !ret && i < c->n; i++)
		if (c->rows[i].start >= behind)
			ret = use(t, c->rows[i].start, c->rows[i].bits);
	return ret;
}

/* Table 0x0E: every 16 GiB a row, a bit where table 0x0D has a row */
static int ranges(struct refs_mkfs_v1x_layout *l)
{
	struct refs_w1x_atab *t = &l->al.tab[REFS_W1X_0E];
	const struct refs_w1x_atab *d = &l->al.tab[REFS_W1X_0D];
	u64 at;
	u32 i;

	for (at = 0; at < l->nblocks; at += SPAN_0E)
		if (!add_row(t, at, min_u64(l->nblocks - at, SPAN_0E) / RANGE))
			return -ENOMEM;
	for (i = 0; i < d->n; i++)
		set(t->rows[d->rows[i].start / SPAN_0E].bm,
		    d->rows[i].start % SPAN_0E / RANGE);
	return 0;
}

/* The pages of the three tables: table 0x0E's root apart, the rest in the
 * reserve, marked in table 0x0C
 */
static int pages(struct refs_mkfs_v1x_layout *l, enum refs_mkfs_why *why)
{
	static const enum refs_w1x_tab order[] = {
		REFS_W1X_0D, REFS_W1X_0C, REFS_W1X_0E
	};
	struct refs_w1x_atab *t = &l->al.tab[REFS_W1X_0C];
	u64 next = l->reserve, b;
	unsigned int i;
	u32 k;

	l->root[REFS_W1X_0E] = ROOT_0E;
	l->root[REFS_W1X_0D] = next++;
	l->root[REFS_W1X_0C] = next++;
	for (i = 0; i < ARRAY_SIZE(order); i++) {
		u32 n = l->al.tab[order[i]].n;

		if (n <= (order[i] == REFS_W1X_0E ? ROOT_ROWS_0E : ROOT_ROWS))
			continue;
		l->nleaf[order[i]] = (n + LEAF_ROWS - 1) / LEAF_ROWS;
		if (l->nleaf[order[i]] > ROOT_CHILDREN) {
			*why = REFS_MKFS_WHY_MAX_1X;
			return -ENOTSUP;
		}
		l->leaf[order[i]] = next;
		next += l->nleaf[order[i]];
	}
	for (b = l->reserve, k = 1; b < next; b++) {
		while (b >= t->rows[k].start + t->rows[k].bits)
			k++;
		set(t->rows[k].bm, b - t->rows[k].start);
	}
	return 0;
}

/**
 * refs_mkfs_v1x_layout() - where everything of a new 1.x volume goes
 * @in: version, size, sector size (the cluster size has to be 64 KiB)
 * @out: the layout; release with refs_mkfs_v1x_layout_free(), also after an
 *	error
 * @why: set to the reason of a refusal
 *
 * Return: 0; -ERANGE below 512 MiB, -ENOTSUP for what 1.x does not have or
 * no fact describes, -ENOMEM.
 */
int refs_mkfs_v1x_layout(const struct refs_mkfs_in *in,
			 struct refs_mkfs_v1x_layout *out,
			 enum refs_mkfs_why *why)
{
	u64 n, b;
	int ret;

	memset(out, 0, sizeof(*out));
	*why = REFS_MKFS_WHY_NONE;
	if (!refs_wver_rf1x(in->minor))
		*why = REFS_MKFS_WHY_VERSION;
	else if (in->cluster_size != 65536)
		*why = REFS_MKFS_WHY_CLUSTER;
	else if (in->sector_size != 512 && in->sector_size != 4096)
		*why = REFS_MKFS_WHY_SECTOR;
	if (*why != REFS_MKFS_WHY_NONE)
		return -ENOTSUP;
	n = in->target_bytes / REFS_MKFS_CONT_BYTES;
	if (n < REFS_MKFS_MIN_CONT_1X) {
		*why = REFS_MKFS_WHY_MIN;
		return -ERANGE;
	}
	/* before anything is allocated: more rows than two levels hold */
	if (n > (u64)ROOT_CHILDREN * LEAF_ROWS * (SPAN_0E / RANGE)) {
		*why = REFS_MKFS_WHY_MAX_1X;
		return -ENOTSUP;
	}
	n *= RANGE;
	out->vkey = in->minor;
	out->nblocks = n;
	out->al.nblocks = n;
	out->sector = in->sector_size;
	out->backup_sector = (in->minor == REFS_WVER_12 ? n * BLOCK :
			      in->target_bytes) / in->sector_size - 1;
	out->sb[0] = 0x1E;
	out->sb[1] = n - 3;
	out->sb[2] = n - 2;
	out->ck[0] = 0x20 + n / 100;
	out->ck[1] = 0x20 + 12 * n / 100;
	out->nreserve = (n / 1000 + CLUSTER - 1) / CLUSTER * CLUSTER + 12;
	out->reserve = FIXED_END + out->nreserve <= RANGE ? FIXED_END : RANGE;
	b = out->reserve + out->nreserve;
	out->page[REFS_MKFS_V1X_OBJ] = b + 2;
	out->page[REFS_MKFS_V1X_PARENT] = b + (in->minor == REFS_WVER_11 ? 4 : 5);
	out->page[REFS_MKFS_V1X_SCHEMA] = b + 8;
	out->page[REFS_MKFS_V1X_VOLINFO] = b + 12;
	out->upcase = b + 16;
	out->stream = b + 24;
	/* the free clusters behind the fixed blocks are taken first */
	if (out->reserve != FIXED_END)
		b = FIXED_END - 28;
	out->page[REFS_MKFS_V1X_ROOTDIR] = b + 28;
	out->page[REFS_MKFS_V1X_SYSDIR] = b + 32;
	out->page[REFS_MKFS_V1X_SECURITY] = b + 36;
	if (out->reserve + out->nreserve + BEHIND > out->ck[0]) {
		*why = REFS_MKFS_WHY_INTERNAL;
		return -EINVAL;
	}
	ret = runs(out);
	if (!ret)
		ret = clusters(out);
	if (!ret)
		ret = ranges(out);
	if (!ret)
		ret = pages(out, why);
	if (ret)
		return ret;
	count_clear(&out->al.tab[REFS_W1X_0C]);
	count_clear(&out->al.tab[REFS_W1X_0D]);
	count_clear(&out->al.tab[REFS_W1X_0E]);
	/* what the reserve has to hold, and the ranges in order */
	if (!isset(out->al.tab[REFS_W1X_0C].rows[1].bm, 0))
		return -EINVAL;
	return 0;
}

/**
 * refs_mkfs_v1x_leaf_first() - the first row of a leaf
 * @l: the layout
 * @t: the table
 * @leaf: 0 to @l->nleaf[@t]; the last one gives the number of rows
 *
 * Return: the row's index.
 */
u32 refs_mkfs_v1x_leaf_first(const struct refs_mkfs_v1x_layout *l,
			     enum refs_w1x_tab t, u32 leaf)
{
	return min_u64(leaf * LEAF_ROWS, l->al.tab[t].n);
}

/**
 * refs_mkfs_v1x_layout_free() - release a layout
 * @l: the layout
 */
void refs_mkfs_v1x_layout_free(struct refs_mkfs_v1x_layout *l)
{
	refs_w1x_alloc_release(&l->al);
	memset(l, 0, sizeof(*l));
}

/* ---- the upcase table (F-V1X-069) ---- */

/* Code units that map to themselves plus @delta; every other one to itself */
static const struct {
	u16 first;
	u16 last;
	u8 step;
	s32 delta;
} upcase_runs[] = {
	{ 0x0061, 0x007A, 1, -32 }, { 0x00E0, 0x00F6, 1, -32 },
	{ 0x00F8, 0x00FE, 1, -32 }, { 0x00FF, 0x00FF, 1, 121 },
	{ 0x0101, 0x012F, 2, -1 }, { 0x0133, 0x0137, 2, -1 },
	{ 0x013A, 0x0148, 2, -1 }, { 0x014B, 0x0177, 2, -1 },
	{ 0x017A, 0x017E, 2, -1 }, { 0x0180, 0x0180, 1, 195 },
	{ 0x0183, 0x0185, 2, -1 }, { 0x0188, 0x0188, 1, -1 },
	{ 0x018C, 0x018C, 1, -1 }, { 0x0192, 0x0192, 1, -1 },
	{ 0x0195, 0x0195, 1, 97 }, { 0x0199, 0x0199, 1, -1 },
	{ 0x019A, 0x019A, 1, 163 }, { 0x019E, 0x019E, 1, 130 },
	{ 0x01A1, 0x01A5, 2, -1 }, { 0x01A8, 0x01A8, 1, -1 },
	{ 0x01AD, 0x01AD, 1, -1 }, { 0x01B0, 0x01B0, 1, -1 },
	{ 0x01B4, 0x01B6, 2, -1 }, { 0x01B9, 0x01B9, 1, -1 },
	{ 0x01BD, 0x01BD, 1, -1 }, { 0x01BF, 0x01BF, 1, 56 },
	{ 0x01C6, 0x01C6, 1, -2 }, { 0x01C9, 0x01C9, 1, -2 },
	{ 0x01CC, 0x01CC, 1, -2 }, { 0x01CE, 0x01DC, 2, -1 },
	{ 0x01DD, 0x01DD, 1, -79 }, { 0x01DF, 0x01EF, 2, -1 },
	{ 0x01F3, 0x01F3, 1, -2 }, { 0x01F5, 0x01F5, 1, -1 },
	{ 0x01F9, 0x021F, 2, -1 }, { 0x0223, 0x0233, 2, -1 },
	{ 0x023C, 0x023C, 1, -1 }, { 0x0242, 0x0242, 1, -1 },
	{ 0x0247, 0x024F, 2, -1 }, { 0x0250, 0x0250, 1, 10783 },
	{ 0x0251, 0x0251, 1, 10780 }, { 0x0253, 0x0253, 1, -210 },
	{ 0x0254, 0x0254, 1, -206 }, { 0x0256, 0x0257, 1, -205 },
	{ 0x0259, 0x0259, 1, -202 }, { 0x025B, 0x025B, 1, -203 },
	{ 0x0260, 0x0260, 1, -205 }, { 0x0263, 0x0263, 1, -207 },
	{ 0x0268, 0x0268, 1, -209 }, { 0x0269, 0x0269, 1, -211 },
	{ 0x026B, 0x026B, 1, 10743 }, { 0x026F, 0x026F, 1, -211 },
	{ 0x0271, 0x0271, 1, 10749 }, { 0x0272, 0x0272, 1, -213 },
	{ 0x0275, 0x0275, 1, -214 }, { 0x027D, 0x027D, 1, 10727 },
	{ 0x0280, 0x0280, 1, -218 }, { 0x0283, 0x0283, 1, -218 },
	{ 0x0288, 0x0288, 1, -218 }, { 0x0289, 0x0289, 1, -69 },
	{ 0x028A, 0x028B, 1, -217 }, { 0x028C, 0x028C, 1, -71 },
	{ 0x0292, 0x0292, 1, -219 }, { 0x0371, 0x0373, 2, -1 },
	{ 0x0377, 0x0377, 1, -1 }, { 0x037B, 0x037D, 1, 130 },
	{ 0x03AC, 0x03AC, 1, -38 }, { 0x03AD, 0x03AF, 1, -37 },
	{ 0x03B1, 0x03C1, 1, -32 }, { 0x03C3, 0x03CB, 1, -32 },
	{ 0x03CC, 0x03CC, 1, -64 }, { 0x03CD, 0x03CE, 1, -63 },
	{ 0x03D7, 0x03D7, 1, -8 }, { 0x03D9, 0x03EF, 2, -1 },
	{ 0x03F2, 0x03F2, 1, 7 }, { 0x03F8, 0x03F8, 1, -1 },
	{ 0x03FB, 0x03FB, 1, -1 }, { 0x0430, 0x044F, 1, -32 },
	{ 0x0450, 0x045F, 1, -80 }, { 0x0461, 0x0481, 2, -1 },
	{ 0x048B, 0x04BF, 2, -1 }, { 0x04C2, 0x04CE, 2, -1 },
	{ 0x04CF, 0x04CF, 1, -15 }, { 0x04D1, 0x0523, 2, -1 },
	{ 0x0561, 0x0586, 1, -48 }, { 0x1D79, 0x1D79, 1, 35332 },
	{ 0x1D7D, 0x1D7D, 1, 3814 }, { 0x1E01, 0x1E95, 2, -1 },
	{ 0x1EA1, 0x1EFF, 2, -1 }, { 0x1F00, 0x1F07, 1, 8 },
	{ 0x1F10, 0x1F15, 1, 8 }, { 0x1F20, 0x1F27, 1, 8 },
	{ 0x1F30, 0x1F37, 1, 8 }, { 0x1F40, 0x1F45, 1, 8 },
	{ 0x1F51, 0x1F57, 2, 8 }, { 0x1F60, 0x1F67, 1, 8 },
	{ 0x1F70, 0x1F71, 1, 74 }, { 0x1F72, 0x1F75, 1, 86 },
	{ 0x1F76, 0x1F77, 1, 100 }, { 0x1F78, 0x1F79, 1, 128 },
	{ 0x1F7A, 0x1F7B, 1, 112 }, { 0x1F7C, 0x1F7D, 1, 126 },
	{ 0x1F80, 0x1F87, 1, 8 }, { 0x1F90, 0x1F97, 1, 8 },
	{ 0x1FA0, 0x1FA7, 1, 8 }, { 0x1FB0, 0x1FB1, 1, 8 },
	{ 0x1FB3, 0x1FB3, 1, 9 }, { 0x1FC3, 0x1FC3, 1, 9 },
	{ 0x1FD0, 0x1FD1, 1, 8 }, { 0x1FE0, 0x1FE1, 1, 8 },
	{ 0x1FE5, 0x1FE5, 1, 7 }, { 0x1FF3, 0x1FF3, 1, 9 },
	{ 0x214E, 0x214E, 1, -28 }, { 0x2170, 0x217F, 1, -16 },
	{ 0x2184, 0x2184, 1, -1 }, { 0x24D0, 0x24E9, 1, -26 },
	{ 0x2C30, 0x2C5E, 1, -48 }, { 0x2C61, 0x2C61, 1, -1 },
	{ 0x2C65, 0x2C65, 1, -10795 }, { 0x2C66, 0x2C66, 1, -10792 },
	{ 0x2C68, 0x2C6C, 2, -1 }, { 0x2C73, 0x2C73, 1, -1 },
	{ 0x2C76, 0x2C76, 1, -1 }, { 0x2C81, 0x2CE3, 2, -1 },
	{ 0x2D00, 0x2D25, 1, -7264 }, { 0xA641, 0xA65F, 2, -1 },
	{ 0xA663, 0xA66D, 2, -1 }, { 0xA681, 0xA697, 2, -1 },
	{ 0xA723, 0xA72F, 2, -1 }, { 0xA733, 0xA76F, 2, -1 },
	{ 0xA77A, 0xA77C, 2, -1 }, { 0xA77F, 0xA787, 2, -1 },
	{ 0xA78C, 0xA78C, 1, -1 }, { 0xFF41, 0xFF5A, 1, -32 },
};

/**
 * refs_mkfs_v1x_upcase() - the upcase table of ReFS 1.1 and 1.2
 * @map: 0x10000 entries, filled
 *
 * Not the table of 3.x: 113 pairs are turned round.
 */
void refs_mkfs_v1x_upcase(u16 *map)
{
	unsigned int i;
	u32 c;

	for (c = 0; c < 0x10000; c++)
		map[c] = c;
	for (i = 0; i < ARRAY_SIZE(upcase_runs); i++)
		for (c = upcase_runs[i].first; c <= upcase_runs[i].last;
		     c += upcase_runs[i].step)
			map[c] = (u16)(c + upcase_runs[i].delta);
}
