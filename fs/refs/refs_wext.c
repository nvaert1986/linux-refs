// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wext.c - the extent map of one stream (spec 035 part B: T005, T006):
 * the runs of a stream table in memory, decoded from and encoded to the
 * compact extent rows, checked when loaded, and edited by one primitive
 * that replaces a VCN range and merges neighbours.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed (docs/format/records.md F-REC-063 to F-REC-076,
 * F-REC-081, F-REC-085; btree.md F-BTREE-049 to F-BTREE-054; features.md
 * F-FEAT-003 to F-FEAT-008, F-FEAT-025, F-FEAT-031; write-side.md F-WR-054):
 *  - V, an extent row is a compact row: +0x00 virtual LCN, +0x08 row
 *    flags, +0x0A row length, +0x0C start VCN and +0x14 cluster count (the
 *    12-byte key), then the digests of a checksummed row, one per unit,
 *    group i (one cluster's) for VCN + i; 3.14 leaves rows longer than
 *    their count after a cut, the groups after the count leftovers
 *    (F-FEAT-025, Q-119);
 *  - V, the flags a writer meets: 0x50 written, 0x40 allocated and never
 *    written, 0x60 mapping no data, and the checksummed flag of the volume
 *    (0xD0, or 0x150 on 3.4 and 3.7 at 64 KiB; F-FEAT-003);
 *  - V, 0xC0 is a zeroed range of an integrity file (F-WR-135, the
 *    checksummed flag 0xD0 without 0x10): its clusters stay allocated, the
 *    row keeps the digests of the old data, and it reads as zeros;
 *  - V, rows ordered by start VCN (F-REC-075), clusters of no row are holes
 *    (F-REC-069);
 *  - V, a writer may store merged runs (F-WR-054).
 *
 * Writer choices, not format facts:
 *  - a map refuses the rows of stream snapshot layers (0x48, 0x58, 0x450,
 *    F-FEAT-061) unless its geometry is marked layered (spec 052), and
 *    always 0x200 and encrypted rows (0x850) unless its geometry is
 *    marked efs (the raw EFS restore of spec 054, refs_wdata_efs()); an
 *    efs map holds 0x850 rows only;
 *  - in a layered map tombstones and weak copies never merge with a
 *    neighbour (the rows Windows wrote stay as they are); a part of a cut
 *    3.14 tombstone keeps the rule of its form, its start VCN in the LCN
 *    field (F-FEAT-061);
 *  - a 0x60 row's LCN is not a cluster address (F-REC-070); in a plain
 *    map which LCN a part of a cut 0x60 row would carry is not stated, so
 *    a replace that cuts one is refused, while a replace that covers it
 *    whole drops it; in a layered map every part keeps its own start VCN
 *    in the LCN field (F-FEAT-073, Windows' cuts of a live 0x60 row);
 *  - neighbours merge when their flags are equal, their VCNs and LCNs
 *    follow on, neither is a 0x60 row and the later one is not cut (the
 *    rows a change keeps apart, such as the raw EFS restore's one row per
 *    allocation, F-FEAT-072 F-9); a merged run stays below 2^32 clusters
 *    (the count is a u32, F-REC-067);
 *  - units of the integrity digests are whole parts of a cluster (4 KiB of
 *    a 4 KiB cluster, 16 KiB of a 64 KiB cluster, F-FEAT-006, F-FEAT-007),
 *    so a run cut at a cluster carries exactly the digests of its clusters;
 *  - a longer row Windows wrote stays as it is while its run is unchanged
 *    (its leftovers kept in @xlen, as Windows keeps them); a run that is
 *    cut, merged or new is written exact (F-FEAT-025's writer rule);
 *  - a checksummed run (and a zeroed one) the writer puts holds at most
 *    REFS_WEXT_CSUM_ROW_DIG_MAX bytes of digests (768 clusters at 4 KiB,
 *    96 at 64 KiB): neighbours merge only within the cap, and a longer
 *    run is cut at it, each piece with the digests of its own clusters.
 *    Windows cut a 1,024-cluster run into 0+768, 768+256 at 4 KiB; its
 *    cut rule is not known, a reader takes any cut and a writer may keep
 *    its own (F-WR-135 (e), V for that). Without the cap one row's
 *    digests outgrow a 16 KiB leaf page (refs_wtree_insert(): -E2BIG).
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_w1x_ext.h"
#include "refs_wdata.h"
#include "refs_wext.h"
#include "refs_wtree.h"
#include "refs_wver.h"

/* Extent row fields (F-REC-063 to F-REC-067) */
#define WX_LCN_OFF		0x00
#define WX_FLAGS_OFF		0x08
#define WX_LEN_OFF		0x0A
#define WX_VCN_OFF		0x0C
#define WX_COUNT_OFF		0x14

/* The most clusters a run holds: its count is a u32 (F-REC-067) */
#define WX_MAX_RUN		0xFFFFFFFFULL

/**
 * refs_wext_geom_get() - the checksum geometry of a volume's data
 * @v: geometry of the volume
 * @g: set
 *
 * The data checksum type must be 2, "by cluster size" (F-FEAT-031, the
 * only value verified): CRC-32C per 4 KiB unit with 4-byte digests on
 * 4 KiB clusters (F-FEAT-006), CRC-64/NVME per 16 KiB unit with 8-byte
 * digests on 64 KiB clusters (F-FEAT-007); the checksummed row flags are
 * the version's (F-FEAT-003).
 *
 * Return: 0, or -EOPNOTSUPP for any other type, cluster size or version.
 */
int refs_wext_geom_get(const struct refs_vbr *v, struct refs_wext_geom *g)
{
	const struct refs_wdata_policy *p;
	int ret;

	if (!v || !g)
		return -EOPNOTSUPP;
	ret = refs_wdata_policy_get(refs_wver_key(v), &p);
	if (ret)
		return ret;
	if (v->csum_type != REFS_CSUM_TYPE_DEFAULT)
		return -EOPNOTSUPP;
	memset(g, 0, sizeof(*g));
	g->cluster_size = v->cluster_size;
	if (v->cluster_size == 4096) {
		g->unit = 4096;
		g->dsize = 4;
		g->csum_type = REFS_CSUM_CRC32C;
		g->csum_flag = p->csum_flag_4k;
	} else if (v->cluster_size == 65536) {
		g->unit = 16384;
		g->dsize = 8;
		g->csum_type = REFS_CSUM_CRC64;
		g->csum_flag = p->csum_flag_64k;
	} else {
		return -EOPNOTSUPP;
	}
	g->units_per_cluster = g->cluster_size / g->unit;
	g->rows1x = refs_wver_rf1x(refs_wver_key(v));
	g->cpc = v->clusters_per_container <= U32_MAX ?
		 (u32)v->clusters_per_container : 0;
	return 0;
}

/* Checkpoint flag 0x80 (F-CKPT-025, F-CKPT-054) and the run flags it picks */
#define WX_CK_RUN80		0x80
#define WX_RUN_CSUM_MASK	0x180
#define WX_RUN_CSUM_100		0x100
#define WX_RUN_CSUM_D0		0xD0

/**
 * refs_wext_geom_ck() - the checksum geometry of a volume's data, with the
 *	checkpoint's flags
 * @v: geometry of the volume
 * @ck_flags: the checkpoint flags (+0x78) the writer keeps
 * @g: set
 *
 * As refs_wext_geom_get(); on 3.14 the checksummed row flag then follows
 * checkpoint flag 0x80 (F-CKPT-054, D, V values): with the bit set, or
 * with CRC-32C data checksums (4 KiB clusters), run flag 0x80 (0xD0);
 * with the bit clear and CRC-64 (64 KiB clusters), 0x100 (0x150). A
 * native 3.14 volume has the bit (0x2682), a 3.4 volume Server 2025
 * upgraded to 3.14 does not (0x2602). On 3.4 and 3.7 the table's flags
 * are the same values (F-FEAT-003).
 *
 * Return: as refs_wext_geom_get().
 */
int refs_wext_geom_ck(const struct refs_vbr *v, u32 ck_flags,
		      struct refs_wext_geom *g)
{
	int ret = refs_wext_geom_get(v, g);

	if (ret)
		return ret;
	if (refs_wver_key(v) == 14 && !(ck_flags & WX_CK_RUN80) &&
	    g->csum_type != REFS_CSUM_CRC32C)
		g->csum_flag = (g->csum_flag & ~WX_RUN_CSUM_MASK) |
			       WX_RUN_CSUM_100;
	return 0;
}

/* Is @flags a row flag word the writer handles (F-REC-081, F-FEAT-003) */
static bool flags_ok(const struct refs_wext_geom *g, u16 flags)
{
	/* 1.x: no unwritten, zeroed or layered rows (FR-038 of spec 057) */
	if (g->rows1x)
		return flags == REFS_WEXT_WRITTEN || flags == g->csum_flag;
	if (g->layered && (flags == REFS_WEXT_TOMB314 ||
			   flags == REFS_WEXT_TOMB37 || flags == REFS_WEXT_WEAK))
		return true;
	/*
	 * a restored sparse file: 0x40 rows over its holes (F-FEAT-072 F-9);
	 * one that is not sparse: 0x840 rows over its unwritten clusters
	 * (F-13)
	 */
	if (g->efs)
		return flags == REFS_WEXT_EFS || flags == REFS_WEXT_UNWRITTEN ||
		       flags == REFS_WEXT_EFS_UNWR;
	/* a zeroed range: only beside the checksummed flag 0xD0 (F-WR-135) */
	if (flags == REFS_WEXT_ZEROED)
		return !g->layered && g->csum_flag == WX_RUN_CSUM_D0;
	return flags == REFS_WEXT_WRITTEN || flags == REFS_WEXT_UNWRITTEN ||
	       flags == REFS_WEXT_NODATA || flags == g->csum_flag;
}

/* A tombstone or a weak copy (F-FEAT-061) */
static bool layer_row(u16 flags)
{
	return flags == REFS_WEXT_TOMB314 || flags == REFS_WEXT_TOMB37 ||
	       flags == REFS_WEXT_WEAK;
}

/* A checksummed run, or a zeroed one that keeps the old digests */
static bool has_dig(const struct refs_wext_geom *g, u16 flags)
{
	return flags == g->csum_flag || flags == REFS_WEXT_ZEROED;
}

/* Bytes of the digests of @n clusters */
static u64 dig_len(const struct refs_wext_geom *g, u64 n)
{
	return n * g->units_per_cluster * g->dsize;
}

/*
 * The most clusters one run of @flags holds (the cap on checksummed runs). On
 * 1.x a run is never longer than the row it was read from, or one cluster
 */
static u64 run_max(const struct refs_wext_geom *g, u16 flags)
{
	u64 per = dig_len(g, 1);

	if (!has_dig(g, flags) || !per || g->rows1x)
		return WX_MAX_RUN;
	if (per >= REFS_WEXT_CSUM_ROW_DIG_MAX)
		return 1;
	return REFS_WEXT_CSUM_ROW_DIG_MAX / per;
}

/**
 * refs_wext_row_parse() - decode one extent row
 * @g: the volume's checksum geometry
 * @row: the row bytes (the whole compact row, F-BTREE-049)
 * @len: their number
 * @e: set to the run; @e->dig points into @row (not owned)
 *
 * Checks: the row length field equals @len; the flags are ones the writer
 * handles; a checksummed row holds whole groups of one cluster's digests,
 * at least one per cluster of its count (F-FEAT-025, Q-119: only those
 * are the run's, the rest are leftovers), any other row is 0x18 bytes
 * (F-REC-081); the count is not zero and the run does not pass the end of
 * the VCN space.
 *
 * Return: 0, or -REFS_EFSCORRUPTED for a row the rules refuse,
 * -EOPNOTSUPP for flags the writer does not edit.
 */
int refs_wext_row_parse(const struct refs_wext_geom *g, const u8 *row,
			u32 len, struct refs_wext *e)
{
	u16 flags;
	u64 want;

	if (g && g->rows1x)
		return refs_w1x_ext_parse(g, row, len, e);
	if (!g || !row || !e || len < REFS_WEXT_ROW_LEN)
		return -REFS_EFSCORRUPTED;
	memset(e, 0, sizeof(*e));
	flags = refs_le16(row + WX_FLAGS_OFF);
	if (refs_le16(row + WX_LEN_OFF) != len)
		return -REFS_EFSCORRUPTED;
	if (!flags_ok(g, flags))
		return -EOPNOTSUPP;
	e->vlcn = refs_le64(row + WX_LCN_OFF);
	e->flags = flags;
	e->vcn = refs_le64(row + WX_VCN_OFF);
	e->n = refs_le32(row + WX_COUNT_OFF);
	if (!e->n || e->vcn + e->n < e->vcn)
		return -REFS_EFSCORRUPTED;
	want = REFS_WEXT_ROW_LEN + (has_dig(g, flags) ? dig_len(g, e->n) : 0);
	if (want != len &&
	    (!has_dig(g, flags) || !dig_len(g, 1) || want > len ||
	     (len - REFS_WEXT_ROW_LEN) % dig_len(g, 1)))
		return -REFS_EFSCORRUPTED;
	if (has_dig(g, flags)) {
		e->dig = (u8 *)row + REFS_WEXT_ROW_LEN;
		e->xlen = len - (u32)want;
	}
	return 0;
}

/**
 * refs_wext_row_len() - length of the row of a run
 * @g: the volume's checksum geometry
 * @e: the run
 *
 * Return: 0x18, plus the digests for a checksummed run (F-FEAT-004).
 */
u32 refs_wext_row_len(const struct refs_wext_geom *g, const struct refs_wext *e)
{
	if (g->rows1x)
		return refs_w1x_ext_len(g, e);
	return REFS_WEXT_ROW_LEN +
	       (has_dig(g, e->flags) ? (u32)dig_len(g, e->n) + e->xlen : 0);
}

/**
 * refs_wext_row_build() - encode one extent row
 * @g: the volume's checksum geometry
 * @e: the run; a checksummed run must carry its digests
 * @out: the row
 * @max: room in @out
 * @len: set to the row length
 *
 * Return: 0, -EINVAL for flags the writer does not write, a run without
 * its digests, a zero count, -ENOSPC when @max is too small.
 */
int refs_wext_row_build(const struct refs_wext_geom *g,
			const struct refs_wext *e, u8 *out, u32 max, u32 *len)
{
	u32 l;

	if (g && g->rows1x)
		return refs_w1x_ext_build(g, e, out, max, len);
	if (!g || !e || !out || !len || !e->n || !flags_ok(g, e->flags) ||
	    (has_dig(g, e->flags) && !e->dig))
		return -EINVAL;
	l = refs_wext_row_len(g, e);
	if (l > max)
		return -ENOSPC;
	memset(out, 0, REFS_WEXT_ROW_LEN);
	refs_put_le64(out + WX_LCN_OFF, e->vlcn);
	refs_put_le16(out + WX_FLAGS_OFF, e->flags);
	refs_put_le16(out + WX_LEN_OFF, l);
	refs_put_le64(out + WX_VCN_OFF, e->vcn);
	refs_put_le32(out + WX_COUNT_OFF, e->n);
	if (has_dig(g, e->flags))
		memcpy(out + REFS_WEXT_ROW_LEN, e->dig,
		       dig_len(g, e->n) + e->xlen);
	*len = l;
	return 0;
}

/**
 * refs_wext_init() - an empty map
 * @m: the map
 * @g: the volume's checksum geometry (copied)
 */
void refs_wext_init(struct refs_wext_map *m, const struct refs_wext_geom *g)
{
	memset(m, 0, sizeof(*m));
	m->g = *g;
}

static void run_free(struct refs_wext *e)
{
	refs_free(e->dig);
	e->dig = NULL;
	e->xlen = 0;
}

/**
 * refs_wext_free() - free a map's runs
 * @m: the map, or NULL
 */
void refs_wext_free(struct refs_wext_map *m)
{
	u32 i;

	if (!m)
		return;
	for (i = 0; i < m->n; i++)
		run_free(&m->r[i]);
	refs_free(m->r);
	m->r = NULL;
	m->n = 0;
	m->cap = 0;
}

/**
 * refs_wext_free_runs() - free runs handed out by refs_wext_replace()
 * @r: the array, or NULL
 * @n: its runs
 */
void refs_wext_free_runs(struct refs_wext *r, u32 n)
{
	u32 i;

	for (i = 0; r && i < n; i++)
		run_free(&r[i]);
	refs_free(r);
}

static int reserve(struct refs_wext **r, u32 *cap, u32 need)
{
	struct refs_wext *nr;
	u32 nc;

	if (need <= *cap)
		return 0;
	nc = *cap ? *cap : 8;
	while (nc < need) {
		if (nc > U32_MAX / 2)
			return -ENOMEM;
		nc *= 2;
	}
	nr = refs_zalloc((size_t)nc * sizeof(*nr));
	if (!nr)
		return -ENOMEM;
	if (*r)
		memcpy(nr, *r, (size_t)*cap * sizeof(*nr));
	refs_free(*r);
	*r = nr;
	*cap = nc;
	return 0;
}

/* A copy of @src's clusters [@off, @off + @n) as a run of its own */
static int run_part(const struct refs_wext_geom *g, const struct refs_wext *src,
		    u64 off, u64 n, bool keep, struct refs_wext *out)
{
	memset(out, 0, sizeof(*out));
	out->vcn = src->vcn + off;
	if (src->flags == REFS_WEXT_NODATA)
		out->vlcn = g->layered && off ? out->vcn : src->vlcn;
	else if (src->flags == REFS_WEXT_TOMB314)
		out->vlcn = out->vcn;
	else
		out->vlcn = src->vlcn + off;
	out->n = (u32)n;
	out->flags = src->flags;
	out->cut = off ? 0 : src->cut;
	if (!src->dig)
		return 0;
	/*
	 * the leftovers stay with the whole run as loaded or cloned only
	 * (F-FEAT-025); a new run is written exact
	 */
	if (keep && !off && n == src->n)
		out->xlen = src->xlen;
	out->dig = refs_alloc(dig_len(g, n) + out->xlen);
	if (!out->dig)
		return -ENOMEM;
	memcpy(out->dig, src->dig + dig_len(g, off),
	       dig_len(g, n) + out->xlen);
	return 0;
}

/**
 * refs_wext_add() - append a run while loading
 * @m: the map
 * @e: the run (digests copied from @e->dig)
 *
 * The runs must come in VCN order (F-REC-075), must not overlap, and must
 * have flags the writer handles with digests exactly for checksummed runs;
 * the map takes no row it would refuse to write back.
 *
 * Return: 0, -REFS_EFSCORRUPTED for a run out of order or overlapping,
 * -EOPNOTSUPP for flags the writer does not edit, -EINVAL for a run
 * without the digests its flags need, -ENOMEM.
 */
int refs_wext_add(struct refs_wext_map *m, const struct refs_wext *e)
{
	struct refs_wext *last;
	int ret;

	if (!m || !e)
		return -EINVAL;
	if (!e->n || e->vcn + e->n < e->vcn)
		return -REFS_EFSCORRUPTED;
	if (!flags_ok(&m->g, e->flags))
		return -EOPNOTSUPP;
	if (has_dig(&m->g, e->flags) != !!e->dig)
		return -EINVAL;
	if (m->n) {
		last = &m->r[m->n - 1];
		if (e->vcn < last->vcn + last->n)
			return -REFS_EFSCORRUPTED;
	}
	ret = reserve(&m->r, &m->cap, m->n + 1);
	if (ret)
		return ret;
	ret = run_part(&m->g, e, 0, e->n, true, &m->r[m->n]);
	if (ret)
		return ret;
	m->n++;
	return 0;
}

/**
 * refs_wext_load_row() - append the run of one extent row while loading
 * @m: the map
 * @row: the row bytes
 * @len: their number
 *
 * Return: as refs_wext_row_parse() and refs_wext_add().
 */
int refs_wext_load_row(struct refs_wext_map *m, const u8 *row, u32 len)
{
	struct refs_wext e;
	int ret;

	ret = refs_wext_row_parse(&m->g, row, len, &e);
	if (ret)
		return ret;
	return refs_wext_add(m, &e);
}

/*
 * May @b follow @a as one run (F-WR-054): a checksummed run only while the
 * merged digests stay within the cap (F-WR-135 (e), the writer's own cut);
 * both in one container (a compressed and a plain one never merge)
 */
static bool mergeable(const struct refs_wext_geom *g, const struct refs_wext *a,
		      const struct refs_wext *b)
{
	u64 win = 2 * (u64)g->cpc;

	/* 1.x: a row per cluster with checksums (FR-041 of spec 057) */
	if (g->rows1x && a->dig)
		return false;
	/* never across the virtual window of a container (one container) */
	if (win && a->vlcn / win != (b->vlcn + b->n - 1) / win)
		return false;
	return a->flags == b->flags && a->flags != REFS_WEXT_NODATA &&
	       !layer_row(a->flags) && !b->cut &&
	       a->vcn + a->n == b->vcn && a->vlcn + a->n == b->vlcn &&
	       (u64)a->n + b->n <= run_max(g, a->flags);
}

/*
 * Appends @src's clusters [@off, @off + @n) to @out as runs of at most the
 * cap each (run_max()), every piece with the digests of its own clusters
 */
static int put_parts(const struct refs_wext_geom *g,
		     const struct refs_wext *src, u64 off, u64 n,
		     struct refs_wext **out, u32 *ocap, u32 *on)
{
	u64 max = run_max(g, src->flags);
	int ret;

	while (n) {
		u64 k = n < max ? n : max;

		ret = reserve(out, ocap, *on + 1);
		if (!ret)
			ret = run_part(g, src, off, k, false, &(*out)[*on]);
		if (ret)
			return ret;
		(*on)++;
		off += k;
		n -= k;
	}
	return 0;
}

/* Joins @b to @a; @b's digests are freed */
static int merge_into(const struct refs_wext_geom *g, struct refs_wext *a,
		      struct refs_wext *b)
{
	if (a->dig) {
		u8 *d = refs_alloc(dig_len(g, (u64)a->n + b->n));

		if (!d)
			return -ENOMEM;
		memcpy(d, a->dig, dig_len(g, a->n));
		memcpy(d + dig_len(g, a->n), b->dig, dig_len(g, b->n));
		refs_free(a->dig);
		a->dig = d;
	}
	a->xlen = 0;	/* a merged run is written exact */
	a->n += b->n;
	run_free(b);
	return 0;
}

/* Index of the first run that ends after @vcn */
static u32 first_after(const struct refs_wext_map *m, u64 vcn)
{
	u32 lo = 0, hi = m->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (m->r[mid].vcn + m->r[mid].n <= vcn)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* The new runs lie inside the range, in order, valid and not overlapping */
static int check_new(const struct refs_wext_map *m, u64 vcn, u64 n,
		     const struct refs_wext *nr, u32 nn)
{
	u64 at = vcn;
	u32 i;

	for (i = 0; i < nn; i++) {
		const struct refs_wext *e = &nr[i];

		if (!e->n || e->vcn < at || e->vcn + e->n < e->vcn ||
		    e->vcn + e->n > vcn + n)
			return -EINVAL;
		if (!flags_ok(&m->g, e->flags) || e->flags == REFS_WEXT_NODATA ||
		    has_dig(&m->g, e->flags) != !!e->dig)
			return -EINVAL;
		at = e->vcn + e->n;
	}
	return 0;
}

/**
 * refs_wext_replace() - replace the clusters of a VCN range
 * @m: the map
 * @vcn: first cluster of the range
 * @n: clusters in the range (not 0)
 * @nr: the new runs, in VCN order, inside the range, not overlapping
 *	(their digests are copied); the parts of the range they do not cover
 *	become holes (F-REC-069)
 * @nn: their number
 * @dropped: set to the old runs' parts inside the range, for the caller to
 *	free or decrement (refs_wext_free_runs()); may be NULL
 * @ndropped: their number
 *
 * Splits the runs at the edges of the range (a checksummed run keeps the
 * digests of its clusters), removes what lies inside, puts the new runs
 * in and merges neighbours (F-WR-054). On an error nothing changed.
 *
 * Return: 0; -EINVAL for a bad range or new run (a 0x60 run is never new);
 * -EOPNOTSUPP when the range cuts a 0x60 run of a map that is not layered;
 * -ENOMEM.
 */
int refs_wext_replace(struct refs_wext_map *m, u64 vcn, u64 n,
		      const struct refs_wext *nr, u32 nn,
		      struct refs_wext **dropped, u32 *ndropped)
{
	struct refs_wext *out = NULL, *drop = NULL;
	u32 ocap = 0, on = 0, dcap = 0, dn = 0, i, a;
	u64 end;
	int ret;

	if (dropped)
		*dropped = NULL;
	if (ndropped)
		*ndropped = 0;
	if (!m || !n || vcn + n < vcn || (nn && !nr))
		return -EINVAL;
	end = vcn + n;
	ret = check_new(m, vcn, n, nr, nn);
	if (ret)
		return ret;
	a = first_after(m, vcn);
	/*
	 * a 0x60 run cut by the range: its parts' LCNs are not stated, except
	 * in a layered map (F-FEAT-073: each part's own start VCN)
	 */
	for (i = a; !m->g.layered && i < m->n && m->r[i].vcn < end; i++) {
		const struct refs_wext *e = &m->r[i];

		if (e->flags == REFS_WEXT_NODATA &&
		    (e->vcn < vcn || e->vcn + e->n > end))
			return -EOPNOTSUPP;
	}
	ret = reserve(&out, &ocap, m->n + nn + 2);
	if (ret)
		goto fail;
	for (i = 0; i < a; i++)
		out[on++] = m->r[i];
	for (i = a; i < m->n && m->r[i].vcn < end; i++) {
		const struct refs_wext *e = &m->r[i];
		u64 lo = e->vcn > vcn ? e->vcn : vcn;
		u64 hi = e->vcn + e->n < end ? e->vcn + e->n : end;

		if (e->vcn < vcn) {
			ret = put_parts(&m->g, e, 0, vcn - e->vcn, &out, &ocap,
					&on);
			if (ret)
				goto fail;
		}
		ret = reserve(&drop, &dcap, dn + 1);
		if (!ret)
			ret = run_part(&m->g, e, lo - e->vcn, hi - lo, false,
				       &drop[dn]);
		if (ret)
			goto fail;
		dn++;
	}
	{
		u32 j;

		for (j = 0; j < nn; j++) {
			ret = put_parts(&m->g, &nr[j], 0, nr[j].n, &out, &ocap,
					&on);
			if (ret)
				goto fail;
		}
	}
	/* the right part of the last run that the range cut */
	for (i = a; i < m->n && m->r[i].vcn < end; i++)
		;
	if (i > a && m->r[i - 1].vcn + m->r[i - 1].n > end) {
		const struct refs_wext *e = &m->r[i - 1];

		ret = put_parts(&m->g, e, end - e->vcn, e->vcn + e->n - end,
				&out, &ocap, &on);
		if (ret)
			goto fail;
	}
	{
		u32 rest = i, j;

		ret = reserve(&out, &ocap, on + (m->n - rest));
		if (ret)
			goto fail;
		for (j = rest; j < m->n; j++)
			out[on++] = m->r[j];
		/* the old runs that were cut or dropped go */
		for (j = a; j < rest; j++)
			run_free(&m->r[j]);
	}
	refs_free(m->r);
	m->r = out;
	m->cap = ocap;
	m->n = on;
	/* merge around the range, from just before it to just after it */
	for (i = a ? a - 1 : 0; i + 1 < m->n;) {
		if (m->r[i].vcn > end)
			break;
		if (mergeable(&m->g, &m->r[i], &m->r[i + 1])) {
			ret = merge_into(&m->g, &m->r[i], &m->r[i + 1]);
			if (ret) {
				/* the map stays valid, changed but unmerged */
				m->dirty = true;
				refs_wext_free_runs(drop, dn);
				return ret;
			}
			memmove(&m->r[i + 1], &m->r[i + 2],
				(m->n - i - 2) * sizeof(*m->r));
			m->n--;
			continue;
		}
		i++;
	}
	m->dirty = true;
	if (dropped) {
		*dropped = drop;
		*ndropped = dn;
	} else {
		refs_wext_free_runs(drop, dn);
	}
	return 0;
fail:
	/* only the copies made here are freed; @m is untouched */
	for (i = 0; i < on; i++)
		if (i >= a)
			run_free(&out[i]);
	refs_free(out);
	refs_wext_free_runs(drop, dn);
	return ret;
}

/**
 * refs_wext_cut_csum() - hold every run of a map to the cap and merge
 * @m: the map
 *
 * For a change that turns runs into checksummed ones or back in place
 * (refs_wdata_integrity()): every checksummed run longer than the cap
 * (REFS_WEXT_CSUM_ROW_DIG_MAX bytes of digests) is cut at it, each piece
 * with the digests of its own clusters, and then neighbours that may merge
 * are joined (F-WR-054; a reader takes any cut, F-WR-135 (e)). On an error
 * the map stays valid, maybe partly cut or merged.
 *
 * Return: 0, -EINVAL, or -ENOMEM.
 */
int refs_wext_cut_csum(struct refs_wext_map *m)
{
	u32 i;
	int ret;

	if (!m)
		return -EINVAL;
	for (i = 0; i < m->n; i++) {
		struct refs_wext *p = NULL;
		u32 pcap = 0, pn = 0;

		if (m->r[i].n <= run_max(&m->g, m->r[i].flags))
			continue;
		ret = put_parts(&m->g, &m->r[i], 0, m->r[i].n, &p, &pcap,
				&pn);
		if (!ret)
			ret = reserve(&m->r, &m->cap, m->n + pn - 1);
		if (ret) {
			refs_wext_free_runs(p, pn);
			return ret;
		}
		run_free(&m->r[i]);
		memmove(&m->r[i + pn], &m->r[i + 1],
			(m->n - i - 1) * sizeof(*m->r));
		memcpy(&m->r[i], p, pn * sizeof(*p));
		refs_free(p);
		m->n += pn - 1;
		i += pn - 1;
		m->dirty = true;
	}
	for (i = 0; i + 1 < m->n;) {
		if (mergeable(&m->g, &m->r[i], &m->r[i + 1])) {
			ret = merge_into(&m->g, &m->r[i], &m->r[i + 1]);
			if (ret)
				return ret;
			memmove(&m->r[i + 1], &m->r[i + 2],
				(m->n - i - 2) * sizeof(*m->r));
			m->n--;
			m->dirty = true;
			continue;
		}
		i++;
	}
	return 0;
}

/**
 * refs_wext_check() - the map's own rules
 * @m: the map
 * @merged: also no two neighbours that would merge (true for a map only
 *	the writer edited: Windows may store a contiguous range in several
 *	rows, F-REC-073)
 *
 * Sorted, not overlapping, counts above zero, flags the writer handles,
 * digests exactly on checksummed runs.
 *
 * Return: 0, or -REFS_EFSCORRUPTED.
 */
int refs_wext_check(const struct refs_wext_map *m, bool merged)
{
	u32 i;

	for (i = 0; i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];

		if (!e->n || !flags_ok(&m->g, e->flags) ||
		    has_dig(&m->g, e->flags) != !!e->dig)
			return -REFS_EFSCORRUPTED;
		if (i && (m->r[i - 1].vcn + m->r[i - 1].n > e->vcn ||
			  (merged && mergeable(&m->g, &m->r[i - 1], e))))
			return -REFS_EFSCORRUPTED;
	}
	return 0;
}

/**
 * refs_wext_clone() - a copy of a map, digests included
 * @dst: set to the copy (refs_wext_free() it)
 * @src: the map
 *
 * The writer keeps the map as loaded next to the edited one, so that
 * refs_wext_store() changes only the rows that differ.
 *
 * Return: 0, or -ENOMEM (@dst is then empty).
 */
int refs_wext_clone(struct refs_wext_map *dst, const struct refs_wext_map *src)
{
	u32 i;
	int ret;

	refs_wext_init(dst, &src->g);
	for (i = 0; i < src->n; i++) {
		ret = reserve(&dst->r, &dst->cap, dst->n + 1);
		if (!ret)
			ret = run_part(&src->g, &src->r[i], 0, src->r[i].n,
				       true, &dst->r[dst->n]);
		if (ret) {
			refs_wext_free(dst);
			return ret;
		}
		dst->n++;
	}
	return 0;
}

/*
 * The key of the row @row: a part of the row (F-BTREE-049), on 1.x its first
 * 16 bytes (F-V1X-016)
 */
static const u8 *row_key(const struct refs_wext_geom *g, const u8 *row,
			 u16 *klen)
{
	*klen = g->rows1x ? REFS_V1X_EXT_KEY_LEN : REFS_WEXT_KEY_LEN;
	return g->rows1x ? row : row + WX_VCN_OFF;
}

/* Delete the row of @e from the stream table (key: VCN and count) */
static int store_del(struct refs_wtree *wt, const struct refs_wext_geom *g,
		     const struct refs_wext *e, u8 *row)
{
	const u8 *key;
	u16 klen;
	u32 len;
	int ret = refs_wext_row_build(g, e, row, 0xFFFF, &len);

	if (ret)
		return ret;
	key = row_key(g, row, &klen);
	return refs_wtree_delete(wt, key, klen);
}

static int store_ins(struct refs_wtree *wt, const struct refs_wext_geom *g,
		     const struct refs_wext *e, u8 *row, bool set)
{
	const u8 *key;
	u16 klen;
	u32 len;
	int ret = refs_wext_row_build(g, e, row, 0xFFFF, &len);

	if (ret)
		return ret;
	key = row_key(g, row, &klen);
	if (set)
		return refs_wtree_update(wt, key, klen, row, len, 0);
	/*
	 * a compact row: the whole row is the value (F-BTREE-049), as on 1.x,
	 * where its row flags are 0 (F-V1X-016)
	 */
	return refs_wtree_insert(wt, key, klen, row, len,
				 g->rows1x ? 0 : e->flags);
}

/* 1.x: the row of @b takes the place of @a's, which has the same key */
static bool same_key(const struct refs_wext_geom *g, const struct refs_wext *a,
		     const struct refs_wext *b)
{
	return g->rows1x && a->vcn == b->vcn && a->n == b->n;
}

static bool same_run(const struct refs_wext_geom *g, const struct refs_wext *a,
		     const struct refs_wext *b)
{
	return a->vcn == b->vcn && a->n == b->n && a->vlcn == b->vlcn &&
	       a->flags == b->flags && a->xlen == b->xlen &&
	       (!a->dig || !memcmp(a->dig, b->dig, dig_len(g, a->n)));
}

/**
 * refs_wext_store() - write the changed runs into the stream table
 * @wt: the stream table, open in the tree writer (its root embedded in the
 *	record or a page; the caller stores the new root, 032)
 * @old: the map as it was loaded from that table
 * @m: the edited map (same geometry)
 *
 * Rows of runs that are equal in both maps stay untouched (T007); every
 * other old row is deleted and every other new row inserted through the
 * tree writer, which splits leaves and grows the root (F-WR-054,
 * F-WR-050). Rows are compact extent rows (F-BTREE-049, F-REC-063 to
 * F-REC-067). A run is not updated in place: its key holds the count,
 * which may change, so it goes as a delete and an insert; on 1.x one whose key
 * stays is updated, so that a page of them is never empty in between.
 *
 * Return: 0, -EINVAL for maps of another geometry, -ENOMEM, or the tree
 * writer's error (the handle is then failed, and so is the transaction).
 */
int refs_wext_store(struct refs_wtree *wt, const struct refs_wext_map *old,
		    const struct refs_wext_map *m)
{
	u32 i = 0, j = 0;
	u8 *row;
	int ret = 0;

	if (!wt || !old || !m || memcmp(&old->g, &m->g, sizeof(m->g)))
		return -EINVAL;
	row = refs_alloc(0xFFFF);
	if (!row)
		return -ENOMEM;
	/* deletes first, so that an insert never meets a key it replaces */
	while (!ret && i < old->n) {
		const struct refs_wext *o = &old->r[i];

		while (j < m->n && m->r[j].vcn < o->vcn)
			j++;
		if (!(j < m->n && (same_run(&m->g, o, &m->r[j]) ||
				   same_key(&m->g, o, &m->r[j]))))
			ret = store_del(wt, &m->g, o, row);
		i++;
	}
	for (i = 0, j = 0; !ret && j < m->n; j++) {
		const struct refs_wext *e = &m->r[j];

		while (i < old->n && old->r[i].vcn < e->vcn)
			i++;
		if (!(i < old->n && same_run(&m->g, &old->r[i], e)))
			ret = store_ins(wt, &m->g, e, row, i < old->n &&
					same_key(&m->g, &old->r[i], e));
	}
	refs_free(row);
	return ret;
}
