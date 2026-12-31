// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wres.c - resident values, named streams and the 3.14 conversion
 * (spec 035 T009, T017, T018, T024 to T026, the data side): the rows the
 * record gets for resident data and streams, the chunks of large resident
 * streams on 3.4 and 3.7, and the stream table that replaces a resident
 * value of 2,048 bytes or more on 3.14. The record itself is 034's.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed, all V unless marked:
 *  - resident value (F-REC-043 to F-REC-054, F-STRM-006): u32 flags 0,
 *    body length, body offset 0x0C, data offset 0x30, allocated size
 *    (twice), size, valid data length = size (F-REC-086), low 16 bits of
 *    +0x38 = 2, the data at +0x3C; the allocated size is the size rounded
 *    up to 8 for a value created by a write, the size itself after an
 *    append, a truncate or a SetLength, and kept by an overwrite in place
 *    (F-REC-049, corrected 2026-12-06): the caller names the form;
 *  - residence on 3.14 below 2,048 bytes, a stream table from 2,048 on,
 *    never back (F-WR-057, D for the exact limit, V at 2,047/2,048);
 *  - keys: simple on 3.4, composite on 3.7 and 3.14 (F-REC-028 to
 *    F-REC-034, F-STRM-003, F-STRM-004), with the 8-byte prefix (u32 total
 *    value length, u32 offset of the part, F-STRM-007);
 *  - chunks of a value larger than one row (F-WR-030, D, V sizes): a row is
 *    at most M = page size / 4 bytes, each part min(rest, M - round8(K +
 *    8)) bytes with K the logical key length; named streams up to 131,072
 *    bytes on 3.4 and 3.7 (F-STRM-015, F-WR-064);
 *  - a non-empty data stream table (F-REC-056 to F-REC-062): schema of the
 *    version, the 3.7 summary form (+0x04 0x28, +0x08 allocated, +0x10 size,
 *    +0x18 valid data length, +0x20 bytes allocated, +0x28 flags 1), its
 *    extent rows (F-REC-063 to F-REC-067), at least 248 bytes on 3.14
 *    (F-WR-095);
 *  - a non-resident named stream on 3.14 (F-STRM-011 to F-STRM-017): a
 *    116-byte reference value with flag 0x10000000 and the stream ID at
 *    +0x3C, and a 0x200 stream set (header row, stream table row) under
 *    non-compact keys;
 *  - the named-stream value, field by field (F-STRM-018): resident, +0x04
 *    0x30 + size, +0x08 0x0C, +0x0C 0x30, +0x18 the size itself (not
 *    rounded), +0x20 and +0x28 the size, u32 +0x30 0 on 3.4 and the size on
 *    3.7 and 3.14, u32 +0x38 2 (with integrity 0x10002 at 4 KiB and
 *    0x20002 at 64 KiB), the data at +0x3C and nothing after it (no
 *    slack); the reference value has +0x18 and u32 +0x30 = the size
 *    rounded up to whole clusters, u32 +0x34 0, the stream ID at +0x3C,
 *    u32 +0x40 0, u32 +0x44 0x1000 and zeros from +0x48 to the end at
 *    0x74 (snapshot streams use +0x44 otherwise and are refused);
 *  - 3.14: a stream of up to 2,047 bytes is resident, one of 2,048 or more
 *    a reference, and a reference never becomes resident again (F-STRM-018,
 *    F-WR-057);
 *  - the stream table of an integrity file has the data checksum type in
 *    its index root u16 +0x16 (F-WR-075, F-FEAT-031) and checksummed rows
 *    (F-WR-048, F-WR-099).
 *
 * Writer choice, not a format fact: the value of resident data ends right
 * after its allocated size (0x3C + allocated): no slack (F-REC-079 allows
 * slack and does not require it); checked against every resident data
 * value of the 3.14 base images (10,041 of 10,041 equal).
 *
 * Not stated, so refused (Principle I):
 *  - a reference whose allocated size does not fit the u32 at +0x30
 *    (F-STRM-018 gives +0x30 4 bytes and +0x34 0): -EFBIG;
 *  - a reference of a snapshot stream (+0x44 not 0x1000, F-STRM-018):
 *    refs_wres_stream_ref_patch() refuses it with -EOPNOTSUPP.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wbulk.h"
#include "refs_wdata.h"
#include "refs_wext.h"
#include "refs_wres.h"
#include "refs_wsnap.h"
#include "refs_wtree.h"
#include "refs_wver.h"

#define WR_PREFIX		8
#define WR_HDR			0x3C	/* value header up to the data */
#define WR_BODY_OFF		0x0C
#define WR_DATA_OFF		0x30
#define WR_LOW			2
#define WR_ATTR_DATA		0x80
#define WR_ATTR_STREAM		0xB0
#define WR_ATTR_SET		0x200
#define WR_FLAG_REF		0x10000000
#define WR_REF_BODY		0x68	/* F-STRM-016 */
#define WR_SUM_LEN		96
#define WR_SUM_SPARSE		0x80000001	/* F-REC-057, F-WR-114 */
#define WR_ELEM_LEN		40

#define WR_STRM_LOW		2		/* F-STRM-018 */
#define WR_STRM_INT_4K		0x10002		/* F-STRM-018 */
#define WR_STRM_INT_64K		0x20002		/* F-STRM-018 */
#define WR_REF_KIND		0x1000		/* F-STRM-018, +0x44 */
#define WR_STREAM_ID_FIRST	0xF000		/* F-STRM-017 */

static u64 round8(u64 v)
{
	return (v + 7) & ~7ULL;
}

/**
 * refs_wres_value_len() - length of a resident data value of @size bytes
 * @size: the data's size
 * @exact: allocated = the size (after a size change, F-REC-049), else the
 *	size rounded up to 8 (a value created by a write)
 *
 * Return: 0x3C plus the allocated size.
 */
u32 refs_wres_value_len(u32 size, bool exact)
{
	return WR_HDR + (u32)(exact ? size : round8(size));
}

/**
 * refs_wres_value_exact() - the form of a stored resident data value
 * @val: the value
 * @len: its length (at least 0x3C)
 *
 * An overwrite in place keeps the allocated size (F-REC-049): the caller
 * writes the new value in the form this returns.
 *
 * Return: true when the allocated size equals the size.
 */
bool refs_wres_value_exact(const u8 *val, u32 len)
{
	return len >= WR_HDR && refs_le64(val + 0x18) == refs_le64(val + 0x20);
}

/**
 * refs_wres_value() - a resident data value
 * @data: the bytes (may be NULL when @size is 0)
 * @size: their number
 * @exact: the form, see refs_wres_value_len() (F-REC-049)
 * @out: gets the value, refs_wres_value_len() bytes
 * @max: room in @out
 *
 * Return: 0, or -ENOSPC.
 */
int refs_wres_value(const u8 *data, u32 size, bool exact, u8 *out, u32 max)
{
	u32 len = refs_wres_value_len(size, exact);
	u64 alloc = exact ? size : round8(size);

	if (len > max || (size && !data))
		return -ENOSPC;
	memset(out, 0, len);
	refs_put_le32(out + 0x04, len - WR_BODY_OFF);	/* F-REC-045 */
	refs_put_le16(out + 0x08, WR_BODY_OFF);		/* F-REC-046 */
	refs_put_le32(out + 0x0C, WR_DATA_OFF);		/* F-REC-047 */
	refs_put_le64(out + 0x18, alloc);		/* F-REC-049 */
	refs_put_le64(out + 0x20, size);		/* F-REC-050 */
	refs_put_le64(out + 0x28, size);		/* F-REC-051, F-REC-086 */
	refs_put_le64(out + 0x30, alloc);		/* F-REC-052 */
	refs_put_le16(out + 0x38, WR_LOW);		/* F-REC-053 */
	if (size)
		memcpy(out + WR_HDR, data, size);	/* F-REC-054 */
	return 0;
}

/**
 * refs_wres_stream_value_len() - length of a resident named stream's value
 * @size: the stream's size
 *
 * Return: 0x3C plus the size (F-STRM-018: no rounding, no slack).
 */
u32 refs_wres_stream_value_len(u32 size)
{
	return WR_HDR + size;
}

/* A named stream's word +0x38 (F-STRM-018); 0 when not stated */
static u32 stream_low(const struct refs_vbr *v, bool integrity)
{
	if (!integrity)
		return WR_STRM_LOW;
	if (v->cluster_size == 4096)
		return WR_STRM_INT_4K;
	return v->cluster_size == 65536 ? WR_STRM_INT_64K : 0;
}

/**
 * refs_wres_stream_value() - the value of a resident named stream
 * @v: geometry of the volume (3.4, 3.7, 3.14)
 * @data: the bytes (may be NULL when @size is 0)
 * @size: their number
 * @integrity: the file has integrity streams (attribute 0x8000)
 * @out: gets the value, refs_wres_stream_value_len() bytes
 * @max: room in @out
 *
 * F-STRM-018: +0x18 the size itself, u32 +0x30 0 on 3.4 and the size on
 * 3.7 and 3.14, u32 +0x38 2, with integrity 0x10002 (4 KiB) or 0x20002
 * (64 KiB), the value ends at 0x3C + the size.
 *
 * Return: 0, -ENOSPC, -EOPNOTSUPP for another cluster size.
 */
int refs_wres_stream_value(const struct refs_vbr *v, const u8 *data, u32 size,
			   bool integrity, u8 *out, u32 max)
{
	u32 len = refs_wres_stream_value_len(size), low = stream_low(v, integrity);

	if (!low)
		return -EOPNOTSUPP;
	if (len < size || len > max || (size && !data))
		return -ENOSPC;
	memset(out, 0, WR_HDR);
	refs_put_le32(out + 0x04, len - WR_BODY_OFF);
	refs_put_le16(out + 0x08, WR_BODY_OFF);
	refs_put_le32(out + 0x0C, WR_DATA_OFF);
	refs_put_le64(out + 0x18, size);
	refs_put_le64(out + 0x20, size);
	refs_put_le64(out + 0x28, size);
	refs_put_le32(out + 0x30, refs_wver_rf34(refs_wver_key(v)) ? 0 : size);
	refs_put_le32(out + 0x38, low);
	if (size)
		memcpy(out + WR_HDR, data, size);
	return 0;
}

/* The logical key of a named stream (F-STRM-003, F-STRM-004) */
static u32 stream_key(u8 vkey, const u8 *name, u16 units, u8 *k)
{
	u32 at;

	if (refs_wver_rf34(vkey)) {
		refs_put_le16(k, WR_ATTR_STREAM);
		refs_put_le16(k + 2, 0);
		at = 4;
	} else {
		refs_put_le16(k, 2);
		refs_put_le16(k + 2, 0x8000);
		refs_put_le16(k + 4, WR_ATTR_STREAM);
		refs_put_le16(k + 6, 5);
		at = 8;
	}
	memcpy(k + at, name, 2u * units);
	return at + 2u * units;
}

/**
 * refs_wres_part_len() - the most value bytes one row of a chunked value
 *	holds (F-WR-030)
 * @v: geometry of the volume
 * @klen: length of the logical key
 *
 * Return: page size / 4 less the key with its 8-byte prefix rounded up to 8.
 */
u32 refs_wres_part_len(const struct refs_vbr *v, u32 klen)
{
	return v->page_size / 4 - (u32)round8(klen + WR_PREFIX);
}

/**
 * refs_wres_stream_rows() - the rows of a resident named stream
 * @v: geometry of the volume (3.4, 3.7, 3.14)
 * @name: the stream's name, UTF-16LE
 * @units: its length in code units (1 to 255, F-WR-064)
 * @data: the stream's bytes
 * @size: their number
 * @integrity: the file has integrity streams
 * @rows: gets the rows in key order (their prefixes give the offsets)
 * @max: room in @rows
 * @n: set to the rows
 * @buf: storage for the value and the keys
 * @buflen: its size
 *
 * The value of F-STRM-018 is cut into parts by the chunk rule (F-WR-030,
 * F-STRM-007, F-STRM-008); a value that fits one part is one row. 1.2 has the
 * rows of 3.4 (F-V1X-021, F-V1X-045 (c)).
 *
 * Return: 0; -EFBIG above 131,072 bytes on 1.2, 3.4 and 3.7 (F-STRM-015); on
 * 3.14 -E2BIG from 2,048 bytes: the stream is non-resident there
 * (F-STRM-018, refs_wres_stream_ref()); -ENOSPC when @rows or @buf is too
 * small; -EINVAL for a bad name; -EOPNOTSUPP for 1.1 and another version.
 */
int refs_wres_stream_rows(const struct refs_vbr *v, const u8 *name, u16 units,
			  const u8 *data, u32 size, bool integrity,
			  struct refs_row *rows, u32 max, u32 *n, u8 *buf,
			  u32 buflen)
{
	const struct refs_wdata_policy *p;
	u8 lk[8 + 2 * 255];
	u32 klen, vlen, part, off, i, need, kat;
	u8 *val;
	int ret;

	if (!v || !name || !units || units > 255 || !rows || !n || !buf)
		return -EINVAL;
	ret = refs_wdata_policy_get(refs_wver_key(v), &p);
	if (ret)
		return ret;
	if (p->no_streams)
		return -EOPNOTSUPP;
	if (p->stream_max && size > p->stream_max)
		return -EFBIG;
	if (p->stream_nonres && size > p->resident_max)
		return -E2BIG;
	if (!stream_low(v, integrity))
		return -EOPNOTSUPP;
	klen = stream_key(refs_wver_key(v), name, units, lk);
	vlen = refs_wres_stream_value_len(size);
	part = refs_wres_part_len(v, klen);
	*n = (vlen + part - 1) / part;
	need = vlen + *n * (WR_PREFIX + klen);
	if (*n > max || need > buflen)
		return -ENOSPC;
	val = buf;
	ret = refs_wres_stream_value(v, data, size, integrity, val, vlen);
	if (ret)
		return ret;
	kat = vlen;
	for (i = 0, off = 0; i < *n; i++, off += part) {
		u8 *k = buf + kat;

		refs_put_le32(k, vlen);		/* total (F-STRM-007) */
		refs_put_le32(k + 4, off);	/* this part's offset */
		memcpy(k + WR_PREFIX, lk, klen);
		rows[i] = (struct refs_row){
			.key = k, .key_len = WR_PREFIX + klen, .val = val + off,
			.val_len = vlen - off < part ? vlen - off : part };
		kat += WR_PREFIX + klen;
	}
	return 0;
}

/**
 * refs_wres_stays_resident() - is a stream of @size bytes kept resident
 * @v: geometry of the volume
 * @named: a named stream (else the unnamed data)
 * @integrity: the file has integrity streams
 * @converted: the stream is already non-resident
 * @size: its size after the change
 *
 * 3.4 and 3.7: named streams always, unnamed data never (F-WR-057,
 * F-STRM-009). 3.14: up to 2,047 bytes, never again once converted
 * (F-WR-057, F-STRM-018); the unnamed data of an integrity file is never
 * resident once it holds a byte (F-WR-053), its named streams follow the
 * size rule (F-STRM-018 names resident streams with integrity).
 *
 * Return: true to keep (or make) the stream resident.
 */
bool refs_wres_stays_resident(const struct refs_vbr *v, bool named,
			      bool integrity, bool converted, u64 size)
{
	const struct refs_wdata_policy *p;

	if (refs_wdata_policy_3x(refs_wver_key(v), &p))
		return false;
	if (!p->resident_ok)
		return named;
	if (converted || size > p->resident_max)
		return false;
	return named || !integrity || !size;
}

/**
 * refs_wres_data_row() - the resident data row of a 3.14 file
 * @v: geometry of the volume (3.14)
 * @data: the bytes
 * @size: their number, at most 2,047 (F-WR-057)
 * @exact: the form of F-REC-049: false for a value created by a write
 *	(allocated rounded up to 8), true after an append, a truncate or a
 *	SetLength; an overwrite keeps the stored form (refs_wres_value_exact())
 * @row: gets the row
 * @buf: storage for key and value
 * @buflen: its size
 *
 * Key 01 00 00 80 80 00 00 00 after the prefix (F-REC-034).
 *
 * Return: 0, -E2BIG from 2,048 bytes (convert, refs_wres_table()),
 * -EOPNOTSUPP on a version without resident data, -ENOSPC.
 */
int refs_wres_data_row(const struct refs_vbr *v, const u8 *data, u32 size,
		       bool exact, struct refs_row *row, u8 *buf, u32 buflen)
{
	const struct refs_wdata_policy *p;
	u32 vlen = refs_wres_value_len(size, exact);
	int ret;

	ret = refs_wdata_policy_3x(refs_wver_key(v), &p);
	if (ret)
		return ret;
	if (!p->resident_ok)
		return -EOPNOTSUPP;
	if (size > p->resident_max)
		return -E2BIG;
	if (buflen < 16 + vlen)
		return -ENOSPC;
	memset(buf, 0, 16);
	refs_put_le32(buf, vlen);
	buf[WR_PREFIX] = 1;
	refs_put_le16(buf + WR_PREFIX + 2, 0x8000);
	refs_put_le16(buf + WR_PREFIX + 4, WR_ATTR_DATA);
	ret = refs_wres_value(data, size, exact, buf + 16, buflen - 16);
	if (ret)
		return ret;
	*row = (struct refs_row){ .key = buf, .key_len = 16, .val = buf + 16,
				  .val_len = vlen };
	return 0;
}

/*
 * The summary area of a stream table (F-REC-057 to F-REC-062; the sparse
 * form F-WR-114 part 2): see refs_wres_table(). The live layer of a file
 * with stream snapshots (spec 052 FR-010): the allocated size is the
 * file's, the size rounded up to clusters (F-FEAT-030, F-FEAT-064: the
 * summaries of a 4 MiB sparse file hold 4 MiB in every layer; F-WR-128:
 * 1 MiB with 16 own clusters), and the bytes actually allocated count the
 * layer's own 0x50, checksummed and 0x40 rows and its 0x60 rows, not weak
 * copies or tombstones (F-WR-128: 0 after a punch that left a weak copy;
 * F-FEAT-064: 0 right after a snapshot; F-FEAT-073 S-8: an extension's
 * 0x60, 0x40 and 0x50 rows all count; refs_wsnap_bytes())
 */
static int wr_summary(const struct refs_vbr *v,
		      const struct refs_wdata_policy *p,
		      const struct refs_wext_map *m, u64 size, bool sparse,
		      u8 *sum)
{
	u64 alloc = 0, mapped;
	u32 i;

	if (m->g.layered) {
		mapped = refs_wsnap_bytes(m, v->cluster_size);
		if (size > U64_MAX - v->cluster_size)
			return -EFBIG;
		alloc = (size + v->cluster_size - 1) / v->cluster_size *
			v->cluster_size;
		goto put;
	}
	for (i = 0; i < m->n; i++)
		alloc += (u64)m->r[i].n * v->cluster_size;
	mapped = alloc;
	if (sparse) {
		if (size > U64_MAX - v->cluster_size)
			return -EFBIG;
		alloc = (size + v->cluster_size - 1) / v->cluster_size *
			v->cluster_size;
	}
put:
	memset(sum, 0, WR_SUM_LEN);
	if (p->summary_form == REFS_WDATA_FORM_34) {
		refs_put_le32(sum, sparse ? WR_SUM_SPARSE : 1);
		refs_put_le64(sum + 0x0C, alloc);
		refs_put_le64(sum + 0x14, size);
		refs_put_le64(sum + 0x1C, size);
		if (sparse)
			refs_put_le64(sum + 0x24, mapped);
	} else {
		refs_put_le32(sum + 0x04, 0x28);
		refs_put_le64(sum + 0x08, alloc);
		refs_put_le64(sum + 0x10, size);
		refs_put_le64(sum + 0x18, size);
		refs_put_le64(sum + 0x20, mapped);
		refs_put_le32(sum + 0x28, sparse ? WR_SUM_SPARSE : 1);
	}
	return 0;
}

/**
 * refs_wres_table_summary() - put the summary of @m into a stream table
 *	value the tree writer edited (refs_wext_store() keeps the root's
 *	table-specific area as it was)
 * @v: geometry of the volume
 * @m: the stream's extent map
 * @size: the stream's size
 * @sparse: the file is sparse
 * @val: the embedded table value (its table-specific area at +0x28, 96
 *	bytes, F-REC-057 to F-REC-062)
 * @len: its length
 *
 * Return: 0, -EINVAL for a value without that area, -EFBIG.
 */
int refs_wres_table_summary(const struct refs_vbr *v,
			    const struct refs_wext_map *m, u64 size,
			    bool sparse, u8 *val, u32 len)
{
	const struct refs_wdata_policy *p;
	struct refs_iroot ir;
	int ret = refs_wdata_policy_3x(refs_wver_key(v), &p);

	if (ret)
		return ret;
	if (refs_iroot_parse(val, len, &ir) || ir.ihdr_off < 0x28 + WR_SUM_LEN)
		return -EINVAL;
	return wr_summary(v, p, m, size, sparse, val + 0x28);
}

/**
 * refs_wres_table_csum() - set the data checksum type of a stream table
 *	value the tree writer edited (it keeps the root's u16 +0x16 as stored)
 * @v: geometry of the volume (unused, for symmetry with the summary)
 * @csum: the checksum type, 0 when integrity is off (F-WR-075, F-FEAT-074
 *	C-6 (f))
 * @val: the embedded table value (its index root at +0)
 * @len: its length
 *
 * Return: 0, -EINVAL for a value that is no index root.
 */
int refs_wres_table_csum(const struct refs_vbr *v, u16 csum, u8 *val,
			 u32 len)
{
	struct refs_iroot ir;

	(void)v;
	if (len < 0x18 || refs_iroot_parse(val, len, &ir))
		return -EINVAL;
	refs_put_le16(val + 0x16, csum);
	return 0;
}

/**
 * refs_wres_table() - the stream table value of a non-resident stream
 * @v: geometry of the volume
 * @m: the stream's extent map (every run fits one row of the table)
 * @size: the stream's size in bytes
 * @integrity: the file has integrity streams: the index root's u16 +0x16
 *	is the data checksum type (F-WR-075, F-FEAT-031)
 * @sparse: the file is sparse (F-REC-057)
 * @out: gets the embedded value
 * @max: room in @out
 * @len: set to its length (at least 248 on 3.14, F-WR-095)
 *
 * The summary of F-REC-057 to F-REC-062: for a file that is not sparse,
 * allocated size and bytes actually allocated = the clusters of the runs
 * (on 3.4 the bytes actually allocated are 0, F-REC-062); for a sparse
 * file flags 0x80000001, allocated size = @size rounded up to whole
 * clusters, holes included, and bytes actually allocated = the mapped
 * clusters (F-WR-114 part 2, F-REC-062, on 3.4 too); size and valid data
 * length = @size (F-REC-086); the runs as compact rows.
 *
 * Return: 0, -E2BIG when the runs do not fit one embedded level (the
 * caller grows the table through refs_wext_store()), -EOPNOTSUPP for
 * another version, -EFBIG, -ENOSPC, -ENOMEM.
 */
int refs_wres_table(const struct refs_vbr *v, const struct refs_wext_map *m,
		    u64 size, bool integrity, bool sparse, u8 *out, u32 max,
		    u32 *len)
{
	const struct refs_wdata_policy *p;
	struct refs_wbulk a = {};
	struct refs_row *rows;
	u8 sum[WR_SUM_LEN] = {}, *rb;
	u64 rlen = 0;
	u32 i, l, at = 0;
	int ret;

	ret = refs_wdata_policy_3x(refs_wver_key(v), &p);
	if (ret)
		return ret;
	if (integrity && !m->g.csum_type)
		return -EOPNOTSUPP;
	for (i = 0; i < m->n; i++)
		rlen += refs_wext_row_len(&m->g, &m->r[i]);
	if (rlen > max)
		return -E2BIG;
	/* 3.1/3.2: a 0x120 root holds at most 5 extent rows (F-WR-131 W-3b) */
	if (refs_wver_rf31(refs_wver_key(v)) && m->n > REFS_WTREE_ROOT_MAX_S31)
		return -E2BIG;
	ret = wr_summary(v, p, m, size, sparse, sum);
	if (ret)
		return ret;
	rows = refs_zalloc((m->n ? m->n : 1) * sizeof(*rows));
	rb = refs_alloc((size_t)rlen + 1);
	if (!rows || !rb) {
		refs_free(rows);
		refs_free(rb);
		return -ENOMEM;
	}
	for (i = 0; i < m->n; i++) {
		ret = refs_wext_row_build(&m->g, &m->r[i], rb + at,
					  (u32)rlen - at, &l);
		if (ret)
			goto out;
		rows[i] = (struct refs_row){ .key = rb + at + 0x0C, .key_len = 12,
					     .val = rb + at, .val_len = l,
					     .flags = m->r[i].flags };
		at += l;
	}
	a.v = v;
	a.schema = p->table_schema;
	a.tsa = sum;
	a.tsa_len = sizeof(sum);
	a.root16 = integrity ? m->g.csum_type : 0;
	a.cmp = refs_cmp_extent_key;
	ret = refs_wbulk_embedded(&a, rows, m->n, out, max, len);
out:
	refs_free(rows);
	refs_free(rb);
	return ret;
}

/*
 * The two rows of a stream set (F-REC-056, F-STRM-012) after their logical
 * key part @lk of @lklen bytes, which ends in the 24-byte element key: the
 * header row (8, 8, 1) with value (0x1001, 1), the table row (0x1000, 8, 0)
 */
static int set_rows(const u8 *lk, u32 lklen, const u8 *table, u32 tlen,
		    struct refs_row *rows, u8 *buf, u32 buflen)
{
	u8 *k1 = buf, *k2 = buf + WR_PREFIX + lklen, *el = k2 + WR_PREFIX + lklen;

	if (buflen < 2 * (WR_PREFIX + lklen) + WR_ELEM_LEN || lklen < 24)
		return -ENOSPC;
	memset(buf, 0, 2 * (WR_PREFIX + lklen) + WR_ELEM_LEN);
	refs_put_le32(k1, WR_ELEM_LEN);
	memcpy(k1 + WR_PREFIX, lk, lklen);
	refs_put_le64(k1 + WR_PREFIX + lklen - 24, 8);
	refs_put_le64(k1 + WR_PREFIX + lklen - 16, 8);
	refs_put_le64(k1 + WR_PREFIX + lklen - 8, 1);
	refs_put_le32(k2, tlen);
	memcpy(k2 + WR_PREFIX, lk, lklen);
	refs_put_le64(k2 + WR_PREFIX + lklen - 24, 0x1000);
	refs_put_le64(k2 + WR_PREFIX + lklen - 16, 8);
	refs_put_le64(k2 + WR_PREFIX + lklen - 8, 0);
	refs_put_le64(el, 0x1001);
	refs_put_le64(el + 8, 1);
	rows[0] = (struct refs_row){ .key = k1, .key_len = WR_PREFIX + lklen,
				     .val = el, .val_len = WR_ELEM_LEN };
	rows[1] = (struct refs_row){ .key = k2, .key_len = WR_PREFIX + lklen,
				     .val = table, .val_len = tlen,
				     .flags = REFS_ROW_FLAG_EMBEDDED };
	return 0;
}

/**
 * refs_wres_data_set() - the rows of non-resident unnamed data on 3.7 and
 *	3.14 (the conversion at 2,048 bytes, T018; a file growing past its
 *	empty table on 3.7)
 * @table: the stream table value (refs_wres_table())
 * @tlen: its length
 * @rows: gets the element row and the data row (F-REC-056, F-REC-034)
 * @buf: storage for their keys and the element value (at least 128 bytes)
 * @buflen: its size
 *
 * Return: 0, or -ENOSPC.
 */
int refs_wres_data_set(const u8 *table, u32 tlen, struct refs_row *rows,
		       u8 *buf, u32 buflen)
{
	u8 lk[32] = {};

	lk[0] = 2;
	refs_put_le16(lk + 2, 0x8000);
	refs_put_le16(lk + 4, WR_ATTR_DATA);
	refs_put_le16(lk + 6, 0x0E);
	return set_rows(lk, sizeof(lk), table, tlen, rows, buf, buflen);
}

/**
 * refs_wres_stream_ref() - the rows of a non-resident named stream on 3.14
 * @v: geometry of the volume (3.14)
 * @name: the stream's name, UTF-16LE
 * @units: its length in code units
 * @id: its stream ID (F-STRM-017: the record's next ID; 034 keeps it)
 * @size: its size; the allocated size is the size rounded up to whole
 *	clusters (F-STRM-018)
 * @integrity: the file has integrity streams
 * @table: its stream table value (refs_wres_table())
 * @tlen: its length
 * @rows: gets the reference row (F-STRM-011, F-STRM-016) and the two rows
 *	of the 0x200 stream set (F-STRM-012, non-compact key F-STRM-014)
 * @buf: storage
 * @buflen: its size (at least 1,024 bytes)
 *
 * The reference value of F-STRM-018: +0x40 0, +0x44 0x1000, zeros to the
 * end of the 0x74 bytes.
 *
 * Return: 0, -EINVAL for a bad name, -ENOSPC, -EFBIG when the allocated
 * size does not fit u32 +0x30, -EOPNOTSUPP on another version or cluster
 * size.
 */
int refs_wres_stream_ref(const struct refs_vbr *v, const u8 *name, u16 units,
			 u32 id, u64 size, bool integrity, const u8 *table,
			 u32 tlen, struct refs_row *rows, u8 *buf, u32 buflen)
{
	u8 lk[8 + 2 * 255], sk[72] = {};
	u32 klen, vlen = WR_BODY_OFF + WR_REF_BODY, low;
	u64 alloc;
	u8 *k, *val;

	if (!v || !name || !units || units > 255 || buflen < 1024)
		return -EINVAL;
	if (refs_wver_key(v) != 14)
		return -EOPNOTSUPP;
	low = stream_low(v, integrity);
	if (!low)
		return -EOPNOTSUPP;
	alloc = (size + v->cluster_size - 1) / v->cluster_size *
		v->cluster_size;
	if (size > U64_MAX - v->cluster_size || alloc > U32_MAX)
		return -EFBIG;
	klen = stream_key(14, name, units, lk);
	if (WR_PREFIX + klen + vlen > buflen - 300)
		return -ENOSPC;
	memset(buf, 0, buflen);
	k = buf;
	val = buf + WR_PREFIX + klen;
	refs_put_le32(k, vlen);
	memcpy(k + WR_PREFIX, lk, klen);
	refs_put_le32(val, WR_FLAG_REF);		/* F-STRM-011 */
	refs_put_le32(val + 0x04, WR_REF_BODY);		/* F-STRM-016 */
	refs_put_le16(val + 0x08, WR_BODY_OFF);
	refs_put_le32(val + 0x0C, WR_DATA_OFF);
	refs_put_le64(val + 0x18, alloc);		/* F-STRM-018 */
	refs_put_le64(val + 0x20, size);
	refs_put_le64(val + 0x28, size);
	refs_put_le32(val + 0x30, (u32)alloc);		/* F-STRM-018 */
	refs_put_le32(val + 0x38, low);
	refs_put_le32(val + 0x3C, id);			/* F-STRM-017 */
	refs_put_le32(val + 0x44, WR_REF_KIND);		/* F-STRM-018 */
	rows[0] = (struct refs_row){ .key = k, .key_len = WR_PREFIX + klen,
				     .val = val, .val_len = vlen };
	/* the non-compact key: 0x200, the ID, the element (F-STRM-014) */
	refs_put_le16(sk, 3);
	refs_put_le16(sk + 0x08 + 2, 0x0C);
	refs_put_le16(sk + 0x08 + 4, 2);
	refs_put_le16(sk + 0x08 + 6, 0x20);
	refs_put_le16(sk + 0x10 + 2, 0x01);
	refs_put_le16(sk + 0x10 + 4, 8);
	refs_put_le16(sk + 0x10 + 6, 0x28);
	refs_put_le16(sk + 0x18 + 2, 0x0E);
	refs_put_le16(sk + 0x18 + 4, 24);
	refs_put_le16(sk + 0x18 + 6, 0x30);
	refs_put_le16(sk + 0x20, WR_ATTR_SET);
	refs_put_le64(sk + 0x28, id);
	return set_rows(sk, sizeof(sk), table, tlen, rows + 1,
			val + vlen, buflen - (u32)(val + vlen - buf));
}

/**
 * refs_wres_next_stream_id() - the ID of a file's next non-resident stream
 * @last: the record's standard information +0x74 (F-REC-025): 0, or the
 *	ID assigned last
 * @id: set to the new ID; the caller stores it at +0x74 in the same
 *	transaction
 *
 * IDs are given per file from 0xF000 upwards and never reused, also over
 * a delete and a remount (F-STRM-017, F-WR-064): the next is @last + 1,
 * or 0xF000 when @last is 0. +0x74 is the last ID given (F-REC-025, V on
 * every image; H whether it is the last given or the highest in use, the
 * same in every case seen).
 *
 * Return: 0, -EFBIG when the IDs are used up, -REFS_EFSCORRUPTED for a
 * value below 0xF000 that is not 0.
 */
int refs_wres_next_stream_id(u32 last, u32 *id)
{
	if (!last) {
		*id = WR_STREAM_ID_FIRST;
		return 0;
	}
	if (last < WR_STREAM_ID_FIRST)
		return -REFS_EFSCORRUPTED;
	if (last == U32_MAX)
		return -EFBIG;
	*id = last + 1;
	return 0;
}

/**
 * refs_wres_stream_ref_patch() - an existing reference with a new size
 *	(T026: writes, truncates and extends inside a 3.14 stream)
 * @v: geometry of the volume (3.14)
 * @old: the reference value as stored (flag 0x10000000, 0x74 bytes)
 * @len: its length
 * @size: the stream's new size
 * @out: gets the value, @len bytes
 *
 * +0x18 and u32 +0x30 become the size rounded up to whole clusters, +0x20
 * and +0x28 the size (F-STRM-018); every other byte is kept.
 *
 * Return: 0, -EINVAL for a value that is not a reference of F-STRM-016,
 * -EOPNOTSUPP for a reference not in the named-stream form of F-STRM-018
 * (a snapshot stream: +0x44 not 0x1000, or bytes +0x40, +0x48 to +0x73
 * not zero), -EFBIG when the allocated size does not fit u32 +0x30.
 */
int refs_wres_stream_ref_patch(const struct refs_vbr *v, const u8 *old, u32 len,
			       u64 size, u8 *out)
{
	u64 alloc;
	u32 i;

	if (!v || !old || !out || refs_wver_key(v) != 14 ||
	    len != WR_BODY_OFF + WR_REF_BODY ||
	    refs_le32(old) != WR_FLAG_REF ||
	    refs_le32(old + 0x04) != WR_REF_BODY ||
	    refs_le16(old + 0x08) != WR_BODY_OFF)
		return -EINVAL;
	if (refs_le32(old + 0x40) || refs_le32(old + 0x44) != WR_REF_KIND)
		return -EOPNOTSUPP;
	for (i = 0x48; i < len; i++)
		if (old[i])
			return -EOPNOTSUPP;
	if (size > U64_MAX - v->cluster_size)
		return -EFBIG;
	alloc = (size + v->cluster_size - 1) / v->cluster_size *
		v->cluster_size;
	if (alloc > U32_MAX)
		return -EFBIG;
	memmove(out, old, len);
	refs_put_le64(out + 0x18, alloc);
	refs_put_le64(out + 0x20, size);
	refs_put_le64(out + 0x28, size);
	refs_put_le32(out + 0x30, (u32)alloc);
	return 0;
}

/**
 * refs_wres_convert() - turn resident data into a stream table (T018)
 * @c: the stream: its map empty, its size 0 (the caller drops the resident
 *	row in the same transaction, 034); @c->integrity gives checksummed
 *	runs and the checksum type in the table (F-WR-053, F-WR-099)
 * @data: the resident bytes, then the bytes of the write that converts
 * @len: their number
 * @size: the stream's size afterwards, at least @len (an extend past
 *	@len adds an unwritten run, F-WR-058)
 * @table: gets the stream table value (refs_wres_table())
 * @max: room in @table
 * @tlen: set to its length
 *
 * 3.14 converts at 2,048 bytes, by a write and by an extend alike, and
 * never back (F-WR-057), unnamed data and named streams alike (F-STRM-018);
 * the data of an integrity file is never resident (F-WR-053): it converts
 * at its first byte. The data goes to new clusters as written runs
 * (refs_wdata_write()); the rows for the record come from
 * refs_wres_data_set() or refs_wres_stream_ref() with @table.
 *
 * Return: 0, -EINVAL for a map that is not empty or a size below @len, or
 * the errors of the write path and of refs_wres_table().
 */
int refs_wres_convert(struct refs_wdata_ctx *c, const u8 *data, u32 len,
		      u64 size, u8 *table, u32 max, u32 *tlen)
{
	int ret;

	if (!c || !c->m || c->m->n || c->size || size < len)
		return -EINVAL;
	ret = refs_wdata_write(c, 0, data, len);
	if (!ret && size > c->size)
		ret = refs_wdata_extend(c, size);
	if (ret)
		return ret;
	return refs_wres_table(c->v, c->m, c->size, c->integrity, c->sparse,
			       table, max, tlen);
}
