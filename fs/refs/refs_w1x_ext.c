// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_ext.c - the stream table of ReFS 1.1 and 1.2 (spec 057 FR-036,
 * FR-037, FR-053, FR-055): its extent rows and its summary.
 *
 * An extent row counts in blocks of 16 KiB, the extent map of the data
 * writer (refs_wext.c) in clusters of 64 KiB. Windows maps whole clusters
 * only (F-V1X-038), so a row that does not is refused, never rounded. There
 * are no unwritten rows: what is not written yet is past the valid data
 * length (FR-038). In the map a run is REFS_WEXT_WRITTEN or, with checksums,
 * has the geometry's flag; the row itself has row flags 0.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_w1x_ext.h"
#include "refs_wext.h"

/* Blocks per cluster (F-V1X-003, F-V1X-004) */
#define X1_BPC			4
/* No block number has more bits: a byte offset is a u64 */
#define X1_BLOCKS_MAX		(U64_MAX / REFS_V1X_BLOCK_SIZE)

/* The checksum header at +0x18 as one word (F-V1X-038) */
#define X1_HDR_OFF		0x18
#define X1_HDR_PLAIN		0x08000000
#define X1_HDR_CSUM		0x08020001

/* The stream table's value (F-V1X-037, F-V1X-046 (f)) */
#define X1_IROOT_FIXED_OFF	0x04
#define X1_IROOT_FIXED		0x28
#define X1_IROOT_FLAGS_OFF	0x08
#define X1_IROOT_NOT_ENFORCED	0x2
#define X1_IROOT_SCHEMA_OFF	0x0C
#define X1_SUM_FLAGS_OFF	0x28
#define X1_SUM_ONE		0x00000001
#define X1_SUM_SPARSE		0x80000000
#define X1_SUM_ALLOC_OFF	0x34
#define X1_SUM_SIZE_OFF		0x3C
#define X1_SUM_VDL_OFF		0x44
#define X1_SUM_BYTES_OFF	0x4C
#define X1_SUM_END		0x54

/* Bytes of the checksums of @n clusters: one of 8 bytes per block */
static u64 dig_len(const struct refs_wext_geom *g, u64 n)
{
	return n * X1_BPC * g->dsize;
}

/**
 * refs_w1x_ext_parse() - refs_wext_row_parse() for a 1.x row
 * @g: the volume's checksum geometry
 * @row: the row's value
 * @len: its length
 * @e: set to the run; @e->dig points into @row (not owned)
 *
 * Return: 0, -REFS_EFSCORRUPTED for a row that breaks the rules of
 * F-V1X-016 and F-V1X-038, -EOPNOTSUPP for one that is not in whole
 * clusters or has another checksum header than Windows writes.
 */
int refs_w1x_ext_parse(const struct refs_wext_geom *g, const u8 *row, u32 len,
		       struct refs_wext *e)
{
	u64 vcn, count, block;
	u32 hdr, dlen;

	if (!g || !row || !e || len < REFS_V1X_EXT_SIZE)
		return -REFS_EFSCORRUPTED;
	memset(e, 0, sizeof(*e));
	vcn = refs_le64(row + REFS_V1X_EXT_VCN);
	count = refs_le64(row + REFS_V1X_EXT_COUNT);
	block = refs_le64(row + REFS_V1X_EXT_BLOCK);
	hdr = refs_le32(row + X1_HDR_OFF);
	dlen = refs_le32(row + REFS_V1X_EXT_CSUM_LEN);
	/* the reader's limit of a count too (refs_stream.c) */
	if (!count || count > U32_MAX || vcn > X1_BLOCKS_MAX - count ||
	    block > X1_BLOCKS_MAX - count)
		return -REFS_EFSCORRUPTED;
	if (vcn % X1_BPC || count % X1_BPC || block % X1_BPC)
		return -EOPNOTSUPP;
	if (hdr != X1_HDR_PLAIN && hdr != X1_HDR_CSUM)
		return -EOPNOTSUPP;
	e->vcn = vcn / X1_BPC;
	e->n = (u32)(count / X1_BPC);
	e->vlcn = block / X1_BPC;
	if (dlen != (hdr == X1_HDR_CSUM ? dig_len(g, e->n) : 0) ||
	    len != REFS_V1X_EXT_SIZE + (u64)dlen)
		return -REFS_EFSCORRUPTED;
	e->flags = REFS_WEXT_WRITTEN;
	if (hdr == X1_HDR_CSUM) {
		e->flags = g->csum_flag;
		e->dig = (u8 *)row + REFS_V1X_EXT_SIZE;
	}
	return 0;
}

/**
 * refs_w1x_ext_len() - refs_wext_row_len() for a 1.x row
 * @g: the volume's checksum geometry
 * @e: the run
 *
 * Return: 32, plus 8 for each block of a checksummed run.
 */
u32 refs_w1x_ext_len(const struct refs_wext_geom *g, const struct refs_wext *e)
{
	return REFS_V1X_EXT_SIZE +
	       (e->flags == g->csum_flag ? (u32)dig_len(g, e->n) : 0);
}

/**
 * refs_w1x_ext_build() - refs_wext_row_build() for a 1.x row
 * @g: the volume's checksum geometry
 * @e: the run; a checksummed run must carry its checksums
 * @out: the row's value; its first REFS_V1X_EXT_KEY_LEN bytes are the key
 * @max: room in @out
 * @len: set to the length
 *
 * Return: 0, -EINVAL for a run 1.x has no row for, -ENOSPC when @max is too
 * small.
 */
int refs_w1x_ext_build(const struct refs_wext_geom *g,
		       const struct refs_wext *e, u8 *out, u32 max, u32 *len)
{
	bool csum;
	u32 l;

	if (!g || !e || !out || !len || !e->n || e->n > U32_MAX / X1_BPC ||
	    e->xlen)
		return -EINVAL;
	csum = e->flags == g->csum_flag;
	if ((!csum && e->flags != REFS_WEXT_WRITTEN) || csum != !!e->dig ||
	    e->vcn > X1_BLOCKS_MAX / X1_BPC - e->n ||
	    e->vlcn > X1_BLOCKS_MAX / X1_BPC - e->n)
		return -EINVAL;
	l = refs_w1x_ext_len(g, e);
	if (l > max)
		return -ENOSPC;
	refs_put_le64(out + REFS_V1X_EXT_VCN, e->vcn * X1_BPC);
	refs_put_le64(out + REFS_V1X_EXT_COUNT, (u64)e->n * X1_BPC);
	refs_put_le64(out + REFS_V1X_EXT_BLOCK, e->vlcn * X1_BPC);
	refs_put_le32(out + X1_HDR_OFF, csum ? X1_HDR_CSUM : X1_HDR_PLAIN);
	refs_put_le32(out + REFS_V1X_EXT_CSUM_LEN, l - REFS_V1X_EXT_SIZE);
	if (csum)
		memcpy(out + REFS_V1X_EXT_SIZE, e->dig, l - REFS_V1X_EXT_SIZE);
	*len = l;
	return 0;
}

/* The index root and the place of the summary in the value @tbl */
static int sum_check(const u8 *tbl, u32 len)
{
	if (!tbl || len < REFS_IROOT_MIN_FIXED ||
	    refs_le16(tbl + X1_IROOT_FIXED_OFF) != X1_IROOT_FIXED ||
	    refs_le32(tbl) < X1_SUM_END || refs_le32(tbl) > len)
		return -REFS_EFSCORRUPTED;
	return 0;
}

/**
 * refs_w1x_sum_get() - the summary of a stream table the writer may change
 * @tbl: the value of the 0x80 attribute row
 * @len: its length
 * @s: set
 *
 * The rules are the driver's (F-V1X-037). A stream whose checksums are not
 * enforced (FR-053), with a checksum type other than none and CRC-64
 * (FR-055), compressed or with flags no fact names is not written.
 *
 * Return: 0, -REFS_EFSCORRUPTED or -EOPNOTSUPP.
 */
int refs_w1x_sum_get(const u8 *tbl, u32 len, struct refs_w1x_sum *s)
{
	u32 flags;
	u16 csum;
	int ret = sum_check(tbl, len);

	if (ret)
		return ret;
	flags = refs_le32(tbl + X1_SUM_FLAGS_OFF);
	csum = refs_le16(tbl + REFS_V1X_IROOT_INTEGRITY_OFF);
	if (refs_le32(tbl + X1_IROOT_SCHEMA_OFF) != REFS_SCHEMA_STREAM_120 ||
	    (refs_le32(tbl + X1_IROOT_FLAGS_OFF) & X1_IROOT_NOT_ENFORCED) ||
	    (csum && csum != REFS_V1X_INTEGRITY_CRC64) ||
	    (flags & ~X1_SUM_SPARSE) != X1_SUM_ONE)
		return -EOPNOTSUPP;
	s->sparse = flags & X1_SUM_SPARSE;
	s->alloc = refs_le64(tbl + X1_SUM_ALLOC_OFF);
	s->size = refs_le64(tbl + X1_SUM_SIZE_OFF);
	s->vdl = refs_le64(tbl + X1_SUM_VDL_OFF);
	s->bytes = refs_le64(tbl + X1_SUM_BYTES_OFF);
	if ((s->alloc | s->size | s->vdl | s->bytes) >> 63 ||
	    s->alloc < s->size)
		return -REFS_EFSCORRUPTED;
	/* the driver does not compare the two, the writer relies on it */
	return s->vdl > s->size ? -EOPNOTSUPP : 0;
}

/**
 * refs_w1x_sum_put() - change the summary of a stream table in place
 * @tbl: the value of the 0x80 attribute row
 * @len: its length
 * @s: the new summary
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_w1x_sum_put(u8 *tbl, u32 len, const struct refs_w1x_sum *s)
{
	int ret = sum_check(tbl, len);

	if (ret)
		return ret;
	refs_put_le32(tbl + X1_SUM_FLAGS_OFF,
		      X1_SUM_ONE | (s->sparse ? X1_SUM_SPARSE : 0));
	refs_put_le64(tbl + X1_SUM_ALLOC_OFF, s->alloc);
	refs_put_le64(tbl + X1_SUM_SIZE_OFF, s->size);
	refs_put_le64(tbl + X1_SUM_VDL_OFF, s->vdl);
	refs_put_le64(tbl + X1_SUM_BYTES_OFF, s->bytes);
	return 0;
}
