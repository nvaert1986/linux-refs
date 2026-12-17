// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wdata.c - the data rows of a record (spec 035): the rows of a new
 * empty file (T008, FR-004), for 034's create (034 T005 hook).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed (write-side.md F-WR-095, F-WR-075; records.md F-REC-028
 * to F-REC-034, F-REC-044 to F-REC-058; features.md F-FEAT-031), all V:
 *  - attribute row keys are an 8-byte prefix (u32 the value's length, u32
 *    0) and the logical key: simple on 3.4 (u16 0x80, u16 0, two zero
 *    bytes, F-REC-028), composite on 3.7 and 3.14 (F-REC-029 to F-REC-034);
 *  - 3.4: one data row whose value is the empty stream table (376 bytes,
 *    schema 0x1A0, summary word +0x00 = 1);
 *  - 3.7: the 40-byte element row (value 0x1001, 1; key with second
 *    sub-key 0x0E = (8, 8, 1)) and the data row (second sub-key (0x1000,
 *    8, 0), row flag 0x1) holding the empty stream table (summary +0x04 =
 *    0x28, flags +0x28 = 1);
 *  - 3.14: one resident data row, key 01 00 00 80 80 00 00 00, a 60-byte
 *    value with every size 0 (F-REC-044 to F-REC-053);
 *  - integrity (F-WR-075): the empty stream table's index root +0x16 is
 *    the data checksum type (F-FEAT-031: 1 at 4 KiB, 2 at 64 KiB); on 3.14
 *    the resident value's +0x3A is that type.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wbulk.h"
#include "refs_wdata.h"
#include "refs_cont.h"
#include "refs_walloc.h"
#include "refs_wext.h"
#include "refs_wintg.h"
#include "refs_wver.h"

/* Attribute type of data (F-REC-037) */
#define WD_ATTR_DATA		0x80
/* The 8-byte key prefix of an attribute row */
#define WD_PREFIX		8
/* The stream table's summary area (F-REC-057 to F-REC-062, F-BTREE-068) */
#define WD_SUM_LEN		96
/* The element row's value (F-REC-056) */
#define WD_ELEM_LEN		40
#define WD_ELEM_NEXT		0x1001
/* The resident data value (F-REC-044 to F-REC-053) */
#define WD_RES_LEN		0x3C
#define WD_RES_BODY_OFF		0x0C
#define WD_RES_DATA_OFF		0x30
#define WD_RES_LOW		2
/* Layout of @buf: keys at 0, values from 128 */
#define WD_KEYS_LEN		128

static void prefix(u8 *k, u32 vlen)
{
	memset(k, 0, WD_PREFIX);
	refs_put_le32(k, vlen);
}

/* The empty data stream table (F-WR-095) as an embedded value */
static int empty_table(const struct refs_vbr *v, u16 table_schema,
		       bool integrity, u8 *out, u32 max, u32 *len)
{
	struct refs_wbulk a = {};
	u8 sum[WD_SUM_LEN] = {};

	if (refs_wver_rf34(v->minor)) {
		refs_put_le32(sum, 1);
	} else {
		refs_put_le32(sum + 0x04, 0x28);
		refs_put_le32(sum + 0x28, 1);
	}
	a.v = v;
	a.schema = table_schema;
	a.tsa = sum;
	a.tsa_len = sizeof(sum);
	/* the data checksum type, F-WR-075, F-FEAT-031 */
	a.root16 = integrity ? (v->cluster_size == 4096 ? REFS_CSUM_CRC32C :
						       REFS_CSUM_CRC64) : 0;
	return refs_wbulk_embedded(&a, NULL, 0, out, max, len);
}

/**
 * refs_wdata_empty_table() - an empty stream table as an embedded root, the
 *	value the ordinary write path gives a new file's data table
 * @v: geometry of the volume (3.4, 3.7 or 3.14)
 * @schema: the table's schema (0x1A0 or 0x200, F-REC-005)
 * @integrity: the file has integrity streams (index root +0x16, F-WR-075)
 * @out: gets the value
 * @max: room in @out
 * @len: set to its length
 *
 * Return: 0, -EOPNOTSUPP for another version, or the bulk builder's error.
 */
int refs_wdata_empty_table(const struct refs_vbr *v, u16 schema,
			   bool integrity, u8 *out, u32 max, u32 *len)
{
	if (!v || v->v1x || v->major != 3 ||
	    !refs_wver_rf_built(v->minor))
		return -EOPNOTSUPP;
	return empty_table(v, schema, integrity, out, max, len);
}

/**
 * refs_wdata_empty_rows() - the data rows of a new empty file
 * @v: geometry of the volume (3.4, 3.7 or 3.14, data checksum type 2)
 * @integrity: the file gets integrity streams (attribute 0x8000)
 * @rows: gets the rows in the record's key order, key and value in @buf
 * @max: room in @rows (2)
 * @n: set to the rows
 * @buf: storage for keys and values
 * @buflen: its size (at least 512 bytes)
 *
 * The caller (034) puts the rows into the new record through the
 * embedded-root path of 032.
 *
 * Return: 0, -EOPNOTSUPP for another version or data checksum type,
 * -ENOSPC when @rows or @buf is too small, or the bulk builder's error.
 */
int refs_wdata_empty_rows(const struct refs_vbr *v, bool integrity,
			  struct refs_row *rows, u32 max, u32 *n, u8 *buf,
			  u32 buflen)
{
	const struct refs_wdata_policy *p;
	u8 *keys = buf, *vals = buf + WD_KEYS_LEN;
	u32 len;
	int ret;

	if (!v || !rows || !n || !buf)
		return -EINVAL;
	if (v->v1x || v->major != 3 ||
	    v->csum_type != REFS_CSUM_TYPE_DEFAULT)
		return -EOPNOTSUPP;
	ret = refs_wdata_policy_get(v->minor, &p);
	if (ret)
		return ret;
	if (buflen < 512 || max < 2)
		return -ENOSPC;
	memset(buf, 0, buflen);
	*n = 0;
	if (p->resident_ok) {
		/* 3.14: the resident row (F-REC-034, F-REC-044 to F-REC-053) */
		prefix(keys, WD_RES_LEN);
		keys[WD_PREFIX] = 1;
		refs_put_le16(keys + WD_PREFIX + 2, 0x8000);
		refs_put_le16(keys + WD_PREFIX + 4, WD_ATTR_DATA);
		refs_put_le32(vals + 0x04, WD_RES_LEN - WD_RES_BODY_OFF);
		refs_put_le16(vals + 0x08, WD_RES_BODY_OFF);
		refs_put_le32(vals + 0x0C, WD_RES_DATA_OFF);
		refs_put_le16(vals + 0x38, WD_RES_LOW);
		if (integrity)
			refs_put_le16(vals + 0x3A, v->cluster_size == 4096 ?
				      REFS_CSUM_CRC32C : REFS_CSUM_CRC64);
		rows[0] = (struct refs_row){ .key = keys, .key_len = 16,
					     .val = vals, .val_len = WD_RES_LEN };
		*n = 1;
		return 0;
	}
	ret = empty_table(v, p->table_schema, integrity, vals + WD_ELEM_LEN,
			  buflen - WD_KEYS_LEN - WD_ELEM_LEN, &len);
	if (ret)
		return ret;
	if (!p->element_row) {
		/* 3.4: simple key 80 00 00 00 00 00 (F-REC-028) */
		prefix(keys, len);
		keys[WD_PREFIX] = WD_ATTR_DATA;
		rows[0] = (struct refs_row){ .key = keys, .key_len = 14,
					     .val = vals + WD_ELEM_LEN,
					     .val_len = len };
		*n = 1;
		return 0;
	}
	/* 3.7: the element row, then the data row (F-REC-056, F-REC-034) */
	prefix(keys, WD_ELEM_LEN);
	keys[WD_PREFIX] = 2;
	refs_put_le16(keys + WD_PREFIX + 2, 0x8000);
	refs_put_le16(keys + WD_PREFIX + 4, WD_ATTR_DATA);
	refs_put_le16(keys + WD_PREFIX + 6, 0x0E);
	refs_put_le64(keys + WD_PREFIX + 8, 8);
	refs_put_le64(keys + WD_PREFIX + 16, 8);
	refs_put_le64(keys + WD_PREFIX + 24, 1);
	refs_put_le64(vals, WD_ELEM_NEXT);
	refs_put_le64(vals + 8, 1);
	rows[0] = (struct refs_row){ .key = keys, .key_len = 40, .val = vals,
				     .val_len = WD_ELEM_LEN };
	memcpy(keys + 40, keys, 40);
	refs_put_le32(keys + 40, len);
	refs_put_le64(keys + 40 + WD_PREFIX + 8, 0x1000);
	refs_put_le64(keys + 40 + WD_PREFIX + 16, 8);
	refs_put_le64(keys + 40 + WD_PREFIX + 24, 0);
	rows[1] = (struct refs_row){ .key = keys + 40, .key_len = 40,
				     .val = vals + WD_ELEM_LEN, .val_len = len,
				     .flags = REFS_ROW_FLAG_EMBEDDED };
	*n = 2;
	return 0;
}

/* ---- the plain write paths (T010 to T015) ---------------------------- */

/*
 * Integrity streams (FR-019 to FR-022; F-WR-048, F-WR-052, F-WR-099, V;
 * the checksummed rows' room in a node is F-BTREE-069's):
 *  - a written cluster of an integrity file is never changed in place: the
 *    cluster is read, changed, written whole to a new cluster with new
 *    digests, and the old one goes to the allocator's hold (copy on write,
 *    F-WR-048 (3), (4), (6)); a truncate inside a cluster rewrites the kept
 *    cluster the same way (F-WR-048 (4), F-WR-099);
 *  - a write into an unwritten (0x40) run goes in place and that part
 *    becomes checksummed; unwritten runs carry no digests, an extend adds
 *    one (F-WR-048, unwritten ranges); a hole or a cluster past the
 *    allocation gets a new checksummed cluster;
 *  - the bytes after the end of file in the last cluster are zero and
 *    covered by the digests (F-WR-048 (1), F-FEAT-008);
 *  - before a cluster is rewritten, every unit whose bytes are carried over
 *    is checked against its digest; a mismatch fails the call with -EIO
 *    before anything changed (F-WR-052);
 *  - a plain written (0x50) run in an integrity file is refused: Windows
 *    keeps a file's rows all checksummed or all plain (F-WR-048 (5)).
 *
 * Writer choices, not format facts:
 *  - the units a call overwrites whole or zeroes are not checked (their
 *    old bytes are not carried over); every other unit of a cluster read
 *    for a rewrite is, the unit the file ends in included when a write
 *    reaches the end of file (F-WR-052: Windows refused that rewrite);
 *  - new clusters are taken as one run when the allocator has one, else in
 *    halves down to one cluster; every new run is written whole, the bytes
 *    the caller does not give are zeros;
 *  - a cluster is read, changed and written back when a write covers part
 *    of it; nothing is cached.
 */

/* The device's real cluster of a run's cluster @k (F-REC-068) */
static int real_of(const struct refs_wdata_ctx *c, const struct refs_wext *e,
		   u64 k, u64 *lcn)
{
	return refs_vlcn_to_lcn(c->cmap, e->vlcn + k, lcn);
}

/* Index of the run holding cluster @vcn, or -1 */
static int run_at(const struct refs_wext_map *m, u64 vcn)
{
	u32 lo = 0, hi = m->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		const struct refs_wext *e = &m->r[mid];

		if (vcn < e->vcn)
			hi = mid;
		else if (vcn >= e->vcn + e->n)
			lo = mid + 1;
		else
			return mid;
	}
	return -1;
}

/* Clusters a size in bytes covers */
static u64 clusters_of(const struct refs_wdata_ctx *c, u64 bytes)
{
	return (bytes + c->v->cluster_size - 1) / c->v->cluster_size;
}

/*
 * One cluster of new content into @cl: the old bytes (written data), or
 * zeros (unwritten, hole, new), then the caller's bytes at @off
 */
static int fill_cluster(struct refs_wdata_ctx *c, int ri, u64 vcn, u8 *cl,
			u32 off, const u8 *buf, u32 len)
{
	u32 cs = c->v->cluster_size;
	int ret = 0;

	memset(cl, 0, cs);
	if (ri >= 0 && c->m->r[ri].flags == REFS_WEXT_WRITTEN &&
	    (off || len < cs)) {
		u64 lcn;

		ret = real_of(c, &c->m->r[ri], vcn - c->m->r[ri].vcn, &lcn);
		if (!ret)
			ret = refs_dev_read(c->dev, lcn * cs, cl, cs);
	}
	if (!ret)
		memcpy(cl + off, buf, len);
	return ret;
}

/* New clusters for [vcn, vcn + n) holding @data (n clusters), as 0x50 runs */
static int write_new(struct refs_wdata_ctx *c, u64 vcn, u64 n, const u8 *data,
		     u16 flags)
{
	u32 cs = c->v->cluster_size;

	while (n) {
		struct refs_walloc_place pl;
		struct refs_wext e = {};
		u32 want = n > U32_MAX ? U32_MAX : (u32)n;
		int ret;

		for (;;) {
			ret = c->al->take(c->al_ctx, REFS_WA_DATA, want, &pl);
			if (ret != -ENOSPC || want == 1)
				break;
			want /= 2;
		}
		if (ret)
			return ret;
		if (data) {
			ret = refs_dev_write_clusters(c->dev, c->v, pl.lcn, data,
						      want);
			if (ret)
				return ret;
			data += (u64)want * cs;
		}
		e.vcn = vcn;
		e.vlcn = pl.vlcn;
		e.n = want;
		e.flags = flags;
		ret = refs_wext_replace(c->m, vcn, want, &e, 1, NULL, NULL);
		if (ret)
			return ret;
		vcn += want;
		n -= want;
	}
	return 0;
}

/* The freed runs back to the allocator, held until durable (F-WR-051) */
static int free_runs(struct refs_wdata_ctx *c, struct refs_wext *d, u32 nd)
{
	u32 i;
	int ret = 0;

	for (i = 0; i < nd && !ret; i++) {
		u64 k, lcn;

		if (d[i].flags == REFS_WEXT_NODATA)
			continue;	/* maps no clusters (F-REC-070) */
		for (k = 0; k < d[i].n && !ret; k++) {
			ret = real_of(c, &d[i], k, &lcn);
			if (!ret)
				ret = c->al->free_at(c->al_ctx, REFS_WA_DATA, lcn, 1);
		}
	}
	refs_wext_free_runs(d, nd);
	return ret;
}

/*
 * The bytes from @c->size to the end of its cluster read as zeros once the
 * file grows past them (F-REC-071, F-REC-086)
 */
static int zero_tail(struct refs_wdata_ctx *c)
{
	u32 cs = c->v->cluster_size, off = c->size % cs;
	u64 vcn = c->size / cs, lcn;
	int ri, ret;
	u8 *cl;

	if (!off)
		return 0;
	ri = run_at(c->m, vcn);
	if (ri < 0 || c->m->r[ri].flags != REFS_WEXT_WRITTEN)
		return 0;	/* a hole or unwritten cluster reads as zeros */
	cl = refs_alloc(cs);
	if (!cl)
		return -ENOMEM;
	ret = real_of(c, &c->m->r[ri], vcn - c->m->r[ri].vcn, &lcn);
	if (!ret)
		ret = refs_dev_read(c->dev, lcn * cs, cl, cs);
	if (!ret) {
		memset(cl + off, 0, cs - off);
		ret = refs_dev_write_clusters(c->dev, c->v, lcn, cl, 1);
	}
	refs_free(cl);
	return ret;
}

/* ---- integrity streams: copy on write with digests (T019 to T023) ---- */

/* Bytes of the digests of one cluster */
static u32 cl_dig(const struct refs_wdata_ctx *c)
{
	return c->m->g.units_per_cluster * c->m->g.dsize;
}

/*
 * Check the units of cluster @cl against @dig, except those lying wholly in
 * [@drop_lo, @drop_hi): their bytes are not carried over (F-WR-052)
 */
static int check_units(const struct refs_wdata_ctx *c, const u8 *cl,
		       const u8 *dig, u32 drop_lo, u32 drop_hi)
{
	struct refs_wext_geom one = c->m->g;
	u32 u;
	int ret;

	one.units_per_cluster = 1;
	one.cluster_size = one.unit;
	for (u = 0; u < c->m->g.units_per_cluster; u++) {
		u32 lo = u * one.unit, hi = lo + one.unit;

		if (drop_lo <= lo && hi <= drop_hi)
			continue;	/* overwritten or zeroed whole */
		ret = refs_wintg_verify(&one, cl + lo, 1, dig + u * one.dsize);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Read written cluster @vcn of run @ri into @cl and check the units that
 * are carried over (all but those inside [@drop_lo, @drop_hi))
 */
static int read_checked(struct refs_wdata_ctx *c, int ri, u64 vcn, u8 *cl,
			u32 drop_lo, u32 drop_hi)
{
	const struct refs_wext *e = &c->m->r[ri];
	u64 lcn;
	int ret;

	if (e->flags != c->m->g.csum_flag || !e->dig)
		return -EOPNOTSUPP;	/* plain rows in an integrity file */
	ret = real_of(c, e, vcn - e->vcn, &lcn);
	if (!ret)
		ret = refs_dev_read(c->dev, lcn * c->v->cluster_size, cl,
				    c->v->cluster_size);
	if (!ret)
		ret = check_units(c, cl, e->dig + (vcn - e->vcn) * cl_dig(c),
				  drop_lo, drop_hi);
	return ret;
}

/*
 * Store @cl as cluster @vcn with its digests: in place when the cluster is
 * unwritten (F-WR-048, unwritten ranges), else in a new cluster, the old
 * written one freed under the hold (copy on write, F-WR-048 (3))
 */
static int store_checked(struct refs_wdata_ctx *c, u64 vcn, const u8 *cl)
{
	int ri = run_at(c->m, vcn);
	struct refs_wext e = {}, *d = NULL;
	u8 dig[64];
	u32 nd = 0;
	u64 lcn;
	int ret;

	if (cl_dig(c) > sizeof(dig))
		return -EINVAL;
	ret = refs_wintg_digests(&c->m->g, cl, 1, dig);
	if (ret)
		return ret;
	if (ri >= 0 && c->m->r[ri].flags != REFS_WEXT_UNWRITTEN &&
	    c->m->r[ri].flags != c->m->g.csum_flag)
		return -EOPNOTSUPP;	/* a 0x60 or a plain run */
	if (ri >= 0 && c->m->r[ri].flags == REFS_WEXT_UNWRITTEN) {
		e = c->m->r[ri];
		ret = real_of(c, &e, vcn - e.vcn, &lcn);
		if (!ret)
			ret = refs_dev_write_clusters(c->dev, c->v, lcn, cl, 1);
		if (ret)
			return ret;
		e.vlcn += vcn - e.vcn;
	} else {
		struct refs_walloc_place pl;

		ret = c->al->take(c->al_ctx, REFS_WA_DATA, 1, &pl);
		if (!ret)
			ret = refs_dev_write_clusters(c->dev, c->v, pl.lcn, cl, 1);
		if (ret)
			return ret;
		e.vlcn = pl.vlcn;
	}
	e.vcn = vcn;
	e.n = 1;
	e.flags = c->m->g.csum_flag;
	e.dig = dig;
	ret = refs_wext_replace(c->m, vcn, 1, &e, 1, &d, &nd);
	if (ret)
		return ret;
	/* an unwritten cluster stays in use; an old written one is freed */
	if (nd && d[0].flags == REFS_WEXT_UNWRITTEN) {
		refs_wext_free_runs(d, nd);
		return 0;
	}
	return free_runs(c, d, nd);
}

/* Every written run of an integrity file must be checksummed */
static int runs_checked(const struct refs_wdata_ctx *c)
{
	u32 i;

	if (!c->m->g.unit || !c->m->g.csum_flag)
		return -EOPNOTSUPP;
	for (i = 0; i < c->m->n; i++)
		if (c->m->r[i].flags != REFS_WEXT_UNWRITTEN &&
		    c->m->r[i].flags != c->m->g.csum_flag)
			return -EOPNOTSUPP;
	return 0;
}

/*
 * Check the first and last cluster a write carries bytes over from, before
 * anything changes (F-WR-052); the bytes past the end of file count as
 * carried (EXP-220 to EXP-222)
 */
static int precheck(struct refs_wdata_ctx *c, u64 off, u64 end, u8 *cl)
{
	u32 cs = c->v->cluster_size;
	u64 ends[2] = { off / cs, (end - 1) / cs };
	int i, ret;

	for (i = 0; i < 2; i++) {
		u64 vcn = ends[i], cstart = vcn * cs;
		u32 lo = off > cstart ? (u32)(off - cstart) : 0;
		u32 hi = end < cstart + cs ? (u32)(end - cstart) : cs;
		int ri = run_at(c->m, vcn);

		if (i && ends[1] == ends[0])
			break;
		if (ri < 0 || c->m->r[ri].flags == REFS_WEXT_UNWRITTEN)
			continue;
		/*
		 * A unit the file ends in counts as partly overwritten even
		 * when the write reaches the end of file (F-WR-052: Windows
		 * refused the rewrite of the whole 1,024-byte file)
		 */
		ret = read_checked(c, ri, vcn, cl, lo, hi);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * The last cluster of an integrity file before it grows: the bytes after
 * the end of file must be zero under the digests (F-WR-048 (1)); a cluster
 * whose tail is not zero is rewritten with zeros (copy on write)
 */
static int zero_tail_checked(struct refs_wdata_ctx *c, u8 *cl)
{
	u32 cs = c->v->cluster_size, off = c->size % cs, i;
	u64 vcn = c->size / cs;
	int ri, ret;

	if (!off)
		return 0;
	ri = run_at(c->m, vcn);
	if (ri < 0 || c->m->r[ri].flags == REFS_WEXT_UNWRITTEN)
		return 0;
	/* units wholly past the end of file would be zeroed: not carried */
	ret = read_checked(c, ri, vcn, cl, (off + c->m->g.unit - 1) /
			   c->m->g.unit * c->m->g.unit, cs);
	if (ret)
		return ret;
	for (i = off; i < cs && !cl[i]; i++)
		;
	if (i == cs)
		return 0;
	memset(cl + off, 0, cs - off);
	return store_checked(c, vcn, cl);
}

/* refs_wdata_write() for a file with integrity streams */
static int write_checked(struct refs_wdata_ctx *c, u64 off, const u8 *buf,
			 u32 len)
{
	u32 cs = c->v->cluster_size;
	u64 end = off + len, osize = c->size, nsize, vcn;
	u8 *cl;
	int ret;

	ret = runs_checked(c);
	if (ret)
		return ret;
	cl = refs_alloc(cs);
	if (!cl)
		return -ENOMEM;
	/* nothing changes before every carried unit checked out (F-WR-052) */
	ret = precheck(c, off, end, cl);
	if (!ret && off > c->size)
		ret = refs_wdata_extend(c, off);
	nsize = end > osize ? end : osize;
	for (vcn = off / cs; !ret && vcn * cs < end; vcn++) {
		u64 cstart = vcn * cs;
		u32 coff = off > cstart ? (u32)(off - cstart) : 0;
		u32 cend = end < cstart + cs ? (u32)(end - cstart) : cs;
		u32 drop = end >= osize && osize < cstart + cs ? cs : cend;
		int ri = run_at(c->m, vcn);

		memset(cl, 0, cs);
		if (ri >= 0 && c->m->r[ri].flags == c->m->g.csum_flag &&
		    (coff || cend < cs))
			ret = read_checked(c, ri, vcn, cl, coff, drop);
		if (ret)
			break;
		memcpy(cl + coff, buf, cend - coff);
		buf += cend - coff;
		/* zeros after the end of file, under the digests */
		if (nsize < cstart + cs)
			memset(cl + (nsize - cstart), 0, cstart + cs - nsize);
		ret = store_checked(c, vcn, cl);
	}
	refs_free(cl);
	if (!ret && end > c->size)
		c->size = end;
	return ret;
}

/* refs_wdata_truncate()'s kept last cluster of an integrity file */
static int truncate_checked(struct refs_wdata_ctx *c, u64 size)
{
	u32 cs = c->v->cluster_size, off = size % cs, unit = c->m->g.unit;
	u64 vcn = size / cs;
	int ri, ret;
	u8 *cl;

	ret = runs_checked(c);
	if (ret || !off || size == c->size)
		return ret;
	ri = run_at(c->m, vcn);
	if (ri < 0 || c->m->r[ri].flags == REFS_WEXT_UNWRITTEN)
		return 0;
	cl = refs_alloc(cs);
	if (!cl)
		return -ENOMEM;
	/* the units wholly past the new end are zeroed, not carried over */
	ret = read_checked(c, ri, vcn, cl, (off + unit - 1) / unit * unit, cs);
	if (!ret) {
		memset(cl + off, 0, cs - off);
		ret = store_checked(c, vcn, cl);
	}
	refs_free(cl);
	return ret;
}

/**
 * refs_wdata_extend() - grow a file without writing (T013, FR-017)
 * @c: the stream
 * @size: the new size in bytes, at least the current one
 *
 * The clusters past the allocation become one unwritten run (0x40, F-WR-058,
 * F-REC-085) that reads as zeros; a sparse file gets no new run (F-WR-031,
 * F-REC-069). The bytes after the old end in its last cluster are zeroed
 * (F-REC-086); in an integrity file they are zero already under the
 * digests, else the cluster is rewritten (F-WR-048 (1)), and the new run
 * carries no digests (F-WR-048, unwritten ranges; F-WR-099 extend).
 *
 * Return: 0, -EINVAL for a smaller size, -EIO for a digest mismatch,
 * -EOPNOTSUPP for plain rows in an integrity file, -ENOSPC, or the
 * device's error.
 */
int refs_wdata_extend(struct refs_wdata_ctx *c, u64 size)
{
	u64 have, want;
	int ret;

	if (!c || size < c->size)
		return -EINVAL;
	if (size == c->size)
		return 0;
	if (c->integrity) {
		u8 *cl;

		ret = runs_checked(c);
		if (ret)
			return ret;
		cl = refs_alloc(c->v->cluster_size);
		if (!cl)
			return -ENOMEM;
		ret = zero_tail_checked(c, cl);
		refs_free(cl);
	} else {
		ret = zero_tail(c);
	}
	if (ret)
		return ret;
	have = clusters_of(c, c->size);
	want = clusters_of(c, size);
	if (!c->sparse && want > have) {
		ret = write_new(c, have, want - have, NULL, REFS_WEXT_UNWRITTEN);
		if (ret)
			return ret;
	}
	c->size = size;
	return 0;
}

/**
 * refs_wdata_truncate() - shrink a file (T014, FR-018)
 * @c: the stream
 * @size: the new size in bytes, at most the current one
 *
 * The runs past the new last cluster go (refs_wext_replace()) and their
 * clusters back to the allocator, held until the checkpoint after the one
 * that frees them is durable (F-WR-051, F-WR-021); the bytes after the new
 * end in its last cluster are not zeroed now: a later growth zeroes them
 * (F-REC-071, F-REC-086). In an integrity file the kept last cluster is
 * rewritten with zeros after the new end and new digests (copy on write,
 * F-WR-048 (4), F-WR-099) before the rest goes.
 *
 * Return: 0, -EINVAL, -EIO for a digest mismatch in the kept part,
 * -EOPNOTSUPP for a cut 0x60 run or plain rows in an integrity file, or
 * the allocator's error.
 */
int refs_wdata_truncate(struct refs_wdata_ctx *c, u64 size)
{
	struct refs_wext *d = NULL;
	u64 keep, top;
	u32 nd = 0;
	int ret;

	if (!c || size > c->size)
		return -EINVAL;
	if (c->integrity) {
		ret = truncate_checked(c, size);
		if (ret)
			return ret;
	}
	keep = clusters_of(c, size);
	top = c->m->n ? c->m->r[c->m->n - 1].vcn + c->m->r[c->m->n - 1].n : 0;
	if (top > keep) {
		ret = refs_wext_replace(c->m, keep, top - keep, NULL, 0, &d, &nd);
		if (ret)
			return ret;
		ret = free_runs(c, d, nd);
		if (ret)
			return ret;
	}
	c->size = size;
	return 0;
}

/**
 * refs_wdata_write() - write bytes into a file (T010 to T013, FR-011 to
 *	FR-015)
 * @c: the stream
 * @off: the first byte
 * @buf: the bytes
 * @len: their number
 *
 * Per cluster, by its state: written data is overwritten in place
 * (F-WR-027 (3), constitution 2.1.1); an unwritten cluster is written in
 * place and becomes written (0x40 to 0x50, F-WR-058); a cluster beyond the
 * allocation or in a hole of a sparse file gets a new cluster (F-WR-027
 * (2), F-WR-058). A write that starts past the end first extends the file
 * (refs_wdata_extend(), F-WR-058, F-REC-086). The file size grows to the
 * write's end; the caller syncs the record (034, T016). A file with
 * integrity streams is written by copy on write with digests (see the
 * integrity rules above).
 *
 * Return: 0, -EIO when a unit the write carries over does not match its
 * digest (nothing changed, F-WR-052), -EOPNOTSUPP for plain rows in an
 * integrity file or a cut 0x60 run, -EFBIG past the VCN space, -ENOSPC,
 * or the device's error.
 */
int refs_wdata_write(struct refs_wdata_ctx *c, u64 off, const u8 *buf,
		     u32 len)
{
	u32 cs;
	u64 vcn, end;
	u8 *cl;
	int ret = 0;

	if (!c || (len && !buf))
		return -EINVAL;
	if (!len)
		return 0;
	if (off + len < off)
		return -EFBIG;
	if (c->integrity)
		return write_checked(c, off, buf, len);
	cs = c->v->cluster_size;
	if (off > c->size) {
		ret = refs_wdata_extend(c, off);
		if (ret)
			return ret;
	} else if (off + len > c->size) {
		ret = zero_tail(c);
		if (ret)
			return ret;
	}
	cl = refs_alloc(cs);
	if (!cl)
		return -ENOMEM;
	end = off + len;
	for (vcn = off / cs; !ret && (u64)vcn * cs < end; vcn++) {
		u64 cstart = vcn * cs;
		u32 coff = off > cstart ? (u32)(off - cstart) : 0;
		u32 clen = (u32)((end < cstart + cs ? end : cstart + cs) -
				 (cstart + coff));
		int ri = run_at(c->m, vcn);
		u64 lcn;

		ret = fill_cluster(c, ri, vcn, cl, coff, buf, clen);
		if (ret)
			break;
		buf += clen;
		if (ri >= 0 && c->m->r[ri].flags == REFS_WEXT_WRITTEN) {
			/* in place (F-WR-027 (3)) */
			ret = real_of(c, &c->m->r[ri], vcn - c->m->r[ri].vcn,
				      &lcn);
			if (!ret)
				ret = refs_dev_write_clusters(c->dev, c->v, lcn,
							      cl, 1);
		} else if (ri >= 0 && c->m->r[ri].flags == REFS_WEXT_UNWRITTEN) {
			/* in place, then named written (F-WR-058) */
			struct refs_wext e = c->m->r[ri];

			ret = real_of(c, &e, vcn - e.vcn, &lcn);
			if (!ret)
				ret = refs_dev_write_clusters(c->dev, c->v, lcn,
							      cl, 1);
			if (!ret) {
				e.vlcn += vcn - e.vcn;
				e.vcn = vcn;
				e.n = 1;
				e.flags = REFS_WEXT_WRITTEN;
				e.dig = NULL;
				ret = refs_wext_replace(c->m, vcn, 1, &e, 1, NULL,
							NULL);
			}
		} else if (ri >= 0) {
			/* a 0x60 run: which clusters it maps is not stated */
			ret = -EOPNOTSUPP;
		} else {
			/* beyond the allocation or a hole: a new cluster */
			ret = write_new(c, vcn, 1, cl, REFS_WEXT_WRITTEN);
		}
	}
	refs_free(cl);
	if (!ret && end > c->size)
		c->size = end;
	return ret;
}

/**
 * refs_wdata_read() - read bytes of a file through its map (tests, 038)
 * @c: the stream
 * @off: the first byte
 * @buf: gets the bytes
 * @len: their number, inside the size
 *
 * Written and checksummed runs are read (the digests are not checked);
 * holes, unwritten and 0x60 runs read as zeros (F-REC-069, F-REC-070,
 * F-REC-085).
 *
 * Return: 0, -EINVAL past the end, or the device's error.
 */
int refs_wdata_read(struct refs_wdata_ctx *c, u64 off, u8 *buf, u32 len)
{
	u32 cs = c->v->cluster_size;
	u8 *cl;
	int ret = 0;

	if (off + len < off || off + len > c->size)
		return -EINVAL;
	cl = refs_alloc(cs);
	if (!cl)
		return -ENOMEM;
	while (len && !ret) {
		u64 vcn = off / cs;
		u32 coff = off % cs, n = cs - coff < len ? cs - coff : len;
		int ri = run_at(c->m, vcn);

		if (ri >= 0 && (c->m->r[ri].flags == REFS_WEXT_WRITTEN ||
				(c->m->r[ri].dig &&
				 c->m->r[ri].flags == c->m->g.csum_flag))) {
			u64 lcn;

			ret = real_of(c, &c->m->r[ri], vcn - c->m->r[ri].vcn,
				      &lcn);
			if (!ret)
				ret = refs_dev_read(c->dev, lcn * cs, cl, cs);
			if (!ret)
				memcpy(buf, cl + coff, n);
		} else {
			memset(buf, 0, n);
		}
		buf += n;
		off += n;
		len -= n;
	}
	refs_free(cl);
	return ret;
}
