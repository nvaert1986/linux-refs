// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_efsraw.c - parser of the raw EFS backup stream (spec 054 FR-008;
 * docs/format/features.md F-FEAT-071).
 *
 * Layout: a 20-byte header (u32 0x100, "ROBS" in UTF-16LE, 8 zero bytes),
 * then records to the end of the buffer. A record starts with a u32 length
 * that counts itself and an 8-byte UTF-16LE tag ("NTFS" or "GURE"):
 *
 * - name record (NTFS): the length and tag (12 bytes), 12 zero bytes, a u32
 *   name length in bytes, the name. The fact gives 48 bytes for the 20-byte
 *   name ":alt:$DATA", which is 12 + 12 + 4 + 20, so the record length is
 *   exactly 28 + the name length and the name follows the u32. Names: the
 *   2 bytes 10 19 (metadata follows), "::$DATA" (the unnamed stream
 *   follows), after the unnamed data one named stream (":NAME:$DATA",
 *   F-FEAT-072 F-5) and its own data records; more than one named stream,
 *   an empty or a sparse one and one of a sparse file are refused with
 *   -EOPNOTSUPP (no sample);
 * - metadata record (GURE): length and tag, a u32 0, the $EFS body;
 * - data record (GURE): a 0x200-byte header whose every byte follows
 *   F-FEAT-072 F-1 and F-11 (refs_efsraw_data_hdr()), then the
 *   ciphertext of the entries that are not 0, in order: one entry for the
 *   whole chunk, or one per cluster (sparse at 4 KiB; a chunk of a file
 *   that is not sparse holding an unwritten cluster). A chunk without
 *   data has no payload.
 *
 * Order: the 10 19 name record, one metadata record, then for a file the
 * "::$DATA" name record and zero or more data records, then at most one
 * named stream's name record and its data records; a folder stream ends
 * after the metadata record.
 *
 * Every value is untrusted: lengths are checked against what is left of the
 * buffer before anything is read, sums are done in u64. The parser
 * allocates nothing that outlives it; the result points into the buffer.
 *
 * F-FEAT-072 F-1 and F-11 state every header byte (V at 4 and 64 KiB):
 * each data record is rebuilt by refs_efsraw_data_hdr() and compared byte
 * for byte (refs_efsraw_data_hdr_ok()). Every chunk covers min(64 KiB,
 * size - offset), sparse or not, so the size is the last record's offset
 * plus its covered bytes (F-11).
 */

#include "refs_efs.h"
#include "refs_efsraw.h"
#include "refs_page.h"
#include "refs_le.h"
#include "refs_util.h"

#define RAW_HDR_LEN		20
#define RAW_MAGIC		0x100
#define REC_MIN			12	/* length and tag */
#define NAME_REC_FIXED		REFS_EFSRAW_NAME_FIXED
#define NAME_ZERO_OFF		12
#define NAME_ZERO_LEN		12
#define NAME_LEN_OFF		24
#define META_REC_FIXED		16	/* length, tag, u32 0 */
#define META_ZERO_OFF		12

#define DATA_OFF_OFF		0x10
#define DATA_REAL_OFF		0x1C
#define DATA_REAL2_OFF		0x20
#define DATA_CLUSTER_OFF	0x28
#define DATA_COUNT_OFF		0x2A
#define DATA_ENT_OFF		0x2C
#define DATA_ENTS_MAX		16
#define CLUSTER_LOG2_4K		0x0C
#define CLUSTER_LOG2_64K	0x10

/* The value header of a 0x100 row (F-REC-043) that refs_efs_parse() reads */
#define VAL_HDR			0x0C
#define VAL_BODY_LEN_OFF	0x04
#define VAL_BODY_OFF_OFF	0x08

static u16 rec_present(const u8 *rec);

static const u8 raw_magic[8] = { 'R', 0, 'O', 0, 'B', 0, 'S', 0 };
static const u8 tag_ntfs[8] = { 'N', 0, 'T', 0, 'F', 0, 'S', 0 };
static const u8 tag_gure[8] = { 'G', 0, 'U', 0, 'R', 0, 'E', 0 };
static const u8 name_meta[2] = { 0x10, 0x19 };
static const u8 name_data[14] = { ':', 0, ':', 0, '$', 0, 'D', 0,
				  'A', 0, 'T', 0, 'A', 0 };
/* every named stream ends in ":$DATA" */
static const u8 name_tail[12] = { ':', 0, '$', 0, 'D', 0, 'A', 0,
				  'T', 0, 'A', 0 };

enum rec_tag {
	TAG_NTFS,
	TAG_GURE,
};

enum name_kind {
	NAME_META,
	NAME_DATA,
	NAME_NAMED,
	NAME_BAD,
};

enum parse_state {
	ST_NAME_META,	/* the 10 19 name record */
	ST_META,	/* the metadata record */
	ST_AFTER,	/* end of the stream (folder) or the ::$DATA name */
	ST_DATA,	/* data records */
	ST_NDATA,	/* data records of the named stream */
};

struct raw_rec {
	const u8 *p;
	u32 len;
	enum rec_tag tag;
};

/* The chunk state the next data record is checked against */
struct prev_chunk {
	u32 real;
};

/* The named stream while it is parsed */
struct named_parse {
	struct refs_efsraw r;	/* its chunks, as a stream of its own */
	struct prev_chunk prev;
	const u8 *name;		/* ":NAME:$DATA" */
	u32 nlen;
};

static int rec_read(const u8 *buf, size_t len, size_t pos,
		    struct raw_rec *rec)
{
	size_t left = len - pos;

	if (left < REC_MIN)
		return -EINVAL;
	rec->p = buf + pos;
	rec->len = refs_le32(rec->p);
	if (rec->len < REC_MIN || rec->len > left)
		return -EINVAL;
	if (!memcmp(rec->p + 4, tag_ntfs, sizeof(tag_ntfs)))
		rec->tag = TAG_NTFS;
	else if (!memcmp(rec->p + 4, tag_gure, sizeof(tag_gure)))
		rec->tag = TAG_GURE;
	else
		return -EINVAL;
	return 0;
}

static int name_read(const struct raw_rec *rec, enum name_kind *kind)
{
	const u8 *name = rec->p + NAME_REC_FIXED;
	u32 i, nlen;

	*kind = NAME_BAD;
	if (rec->len < NAME_REC_FIXED)
		return -EINVAL;
	for (i = 0; i < NAME_ZERO_LEN; i++)
		if (rec->p[NAME_ZERO_OFF + i])
			return -EINVAL;
	nlen = refs_le32(rec->p + NAME_LEN_OFF);
	if (nlen != rec->len - NAME_REC_FIXED)
		return -EINVAL;
	if (nlen == sizeof(name_meta) && !memcmp(name, name_meta, nlen))
		*kind = NAME_META;
	else if (nlen == sizeof(name_data) && !memcmp(name, name_data, nlen))
		*kind = NAME_DATA;
	else if (nlen >= 2 + 2 + sizeof(name_tail) && !(nlen & 1) &&
		 name[0] == ':' && !name[1] &&
		 !memcmp(name + nlen - sizeof(name_tail), name_tail,
			 sizeof(name_tail)))
		*kind = NAME_NAMED;
	return 0;
}

/* The $EFS body must parse as version 2 or 4 (refs_efs_parse()) */
static int meta_read(const struct raw_rec *rec, struct refs_efsraw *r)
{
	u32 blen = rec->len - META_REC_FIXED;
	struct refs_efs efs;
	u8 *val;
	int ret;

	if (!blen || blen > U32_MAX - VAL_HDR ||
	    refs_le32(rec->p + META_ZERO_OFF))
		return -EINVAL;
	val = refs_alloc(VAL_HDR + blen);
	if (!val)
		return -ENOMEM;
	memset(val, 0, VAL_HDR);
	refs_put_le32(val + VAL_BODY_LEN_OFF, blen);
	refs_put_le16(val + VAL_BODY_OFF_OFF, VAL_HDR);
	memcpy(val + VAL_HDR, rec->p + META_REC_FIXED, blen);
	ret = refs_efs_parse(val, VAL_HDR + blen, &efs);
	refs_free(val);
	if (ret)
		return ret == -ENOMEM ? ret : -EINVAL;
	if (efs.version != 2 && efs.version != 4) {
		refs_efs_free(&efs);
		return -EINVAL;
	}
	r->efs_version = efs.version;
	refs_efs_free(&efs);
	r->body = rec->p + META_REC_FIXED;
	r->body_len = blen;
	return 0;
}

/*
 * The form of a data record from its header (F-1, F-11): sparse when the
 * flag after "EXTD" is 5 or 1; 0 and 2 are a file that is not sparse.
 * refs_efsraw_data_hdr_ok() then checks every byte, so a wrong form is
 * refused there.
 */
static bool data_sparse(const u8 *p)
{
	u32 n = p[DATA_COUNT_OFF], flag;

	if (n > DATA_ENTS_MAX)
		return false;
	flag = refs_le32(p + DATA_ENT_OFF + 4 * n + 8);
	return flag == 1 || flag == 5;
}

/*
 * A data record (F-FEAT-072 F-1, F-11): every header byte must be the one
 * refs_efsraw_data_hdr() builds, so the record length, the covered bytes,
 * the entries and the payload length are all checked here. Every chunk
 * covers min(64 KiB, size - offset), sparse or not, so the size is the
 * last record's offset plus its covered bytes (F-11).
 */
static int data_read(const struct raw_rec *rec, struct refs_efsraw *r,
		     struct prev_chunk *prev)
{
	const u8 *p = rec->p;
	u32 idx = r->nchunks, cov, cs;
	u64 off = (u64)idx * REFS_EFSRAW_CHUNK, size;
	bool sparse;
	u8 cl;

	if (rec->len < REFS_EFSRAW_REC_HDR || idx == U32_MAX)
		return -EINVAL;
	/* no chunk is skipped, no offset goes back (F-FEAT-071, F-FEAT-078) */
	if (refs_le64(p + DATA_OFF_OFF) != off)
		return -EINVAL;
	cl = p[DATA_CLUSTER_OFF];
	if (cl == CLUSTER_LOG2_4K)
		cs = 4096;
	else if (cl == CLUSTER_LOG2_64K)
		cs = 65536;
	else
		return -EINVAL;
	sparse = data_sparse(p);
	if (idx && (cl != r->cluster_log2 || sparse != r->sparse))
		return -EINVAL;
	/* every chunk but the last is a full one */
	if (idx && prev->real != REFS_EFSRAW_CHUNK)
		return -EINVAL;
	cov = refs_le32(p + DATA_REAL_OFF);
	if (!cov || cov > REFS_EFSRAW_CHUNK)
		return -EINVAL;
	size = off + cov;
	if (refs_efsraw_data_hdr_ok(p, size, cs, sparse))
		return -EINVAL;
	r->size = size;
	r->size_stated = true;
	r->sparse = sparse;
	r->cluster_log2 = cl;
	prev->real = cov;
	r->nchunks++;
	return 0;
}

static int name_step(const struct raw_rec *rec, enum parse_state *st,
		     struct refs_efsraw *r, struct named_parse *np,
		     const u8 *buf, size_t len, size_t next)
{
	enum name_kind kind;
	int ret = name_read(rec, &kind);

	if (ret)
		return ret;
	if (kind == NAME_NAMED) {
		/* one named stream after the unnamed data (F-5) */
		if (*st == ST_NDATA)
			return -EOPNOTSUPP;
		if (*st != ST_DATA)
			return -EINVAL;
		r->chunks_len = (size_t)(rec->p - r->chunks);
		np->name = rec->p + NAME_REC_FIXED;
		np->nlen = rec->len - NAME_REC_FIXED;
		np->r.kind = REFS_EFSRAW_FILE;
		np->r.chunks = buf + next;
		np->r.chunks_len = len - next;
		*st = ST_NDATA;
		return 0;
	}
	if (*st == ST_NAME_META && kind == NAME_META) {
		*st = ST_META;
		return 0;
	}
	if (*st == ST_AFTER && kind == NAME_DATA) {
		r->kind = REFS_EFSRAW_FILE;
		r->chunks = buf + next;
		r->chunks_len = len - next;
		*st = ST_DATA;
		return 0;
	}
	return -EINVAL;
}

/*
 * The named stream once its records are read (F-FEAT-072 F-5): its data
 * as a stream of its own in @r's ns_ fields. Only the form of the sample
 * is taken: data that is not sparse in a file that is not sparse, in the
 * file's cluster size; an empty or a sparse named stream, or one of a
 * sparse file, has no sample and is refused.
 */
static int named_finish(struct refs_efsraw *r, struct named_parse *np)
{
	u32 units = (np->nlen - 2 - sizeof(name_tail)) / 2;

	if (!np->r.nchunks || np->r.sparse || r->sparse)
		return -EOPNOTSUPP;
	if (units > REFS_EFSRAW_NAME_MAX)
		return -EINVAL;
	if (r->nchunks && np->r.cluster_log2 != r->cluster_log2)
		return -EINVAL;
	r->named = true;
	r->ns_name = np->name + 2;
	r->ns_units = units;
	r->ns_size = np->r.size;
	r->ns_nchunks = np->r.nchunks;
	r->ns_chunks = np->r.chunks;
	r->ns_chunks_len = np->r.chunks_len;
	if (!r->nchunks)
		r->cluster_log2 = np->r.cluster_log2;
	return 0;
}

static int parse_stream(const u8 *buf, size_t len, struct refs_efsraw *r)
{
	enum parse_state st = ST_NAME_META;
	struct prev_chunk prev = { 0 };
	struct named_parse *np;
	struct raw_rec rec;
	size_t pos;
	int ret;

	if (len < RAW_HDR_LEN || refs_le32(buf) != RAW_MAGIC ||
	    memcmp(buf + 4, raw_magic, sizeof(raw_magic)))
		return -EINVAL;
	for (pos = 12; pos < RAW_HDR_LEN; pos++)
		if (buf[pos])
			return -EINVAL;
	np = refs_zalloc(sizeof(*np));
	if (!np)
		return -ENOMEM;
	r->kind = REFS_EFSRAW_FOLDER;
	pos = RAW_HDR_LEN;
	ret = 0;
	while (!ret && pos < len) {
		ret = rec_read(buf, len, pos, &rec);
		if (ret)
			break;
		pos += rec.len;
		if (rec.tag == TAG_NTFS) {
			ret = name_step(&rec, &st, r, np, buf, len, pos);
		} else if (st == ST_META) {
			ret = meta_read(&rec, r);
			st = ST_AFTER;
		} else if (st == ST_DATA) {
			ret = data_read(&rec, r, &prev);
		} else if (st == ST_NDATA) {
			ret = data_read(&rec, &np->r, &np->prev);
		} else {
			ret = -EINVAL;
		}
	}
	if (!ret && (st == ST_NAME_META || st == ST_META))
		ret = -EINVAL;
	if (!ret && st == ST_NDATA)
		ret = named_finish(r, np);
	refs_free(np);
	if (ret)
		return ret;
	if (!r->sparse)
		r->size_stated = true;
	return 0;
}

/**
 * refs_efsraw_parse() - check a raw EFS backup stream (FR-008)
 * @buf: the whole stream
 * @len: its length
 * @r: result; it points into @buf, so @buf must outlive it. Nothing is
 *	allocated that outlives the call, there is nothing to free.
 *
 * Return: 0, -EOPNOTSUPP for more than one named stream, an empty or a
 * sparse one, or one of a sparse file, -ENOMEM, or -EINVAL for anything
 * else outside F-FEAT-071 and F-FEAT-072 F-1 and F-5.
 * On failure @r is zeroed.
 */
int refs_efsraw_parse(const u8 *buf, size_t len, struct refs_efsraw *r)
{
	int ret;

	memset(r, 0, sizeof(*r));
	ret = parse_stream(buf, len, r);
	if (ret)
		memset(r, 0, sizeof(*r));
	return ret;
}

/**
 * refs_efsraw_named() - the named stream of a parsed file stream as a
 *	stream of its own (F-FEAT-072 F-5)
 * @r: from refs_efsraw_parse()
 * @out: gets the named stream: its chunks, size and cluster size, the
 *	$EFS body of @r; refs_efsraw_next() and refs_efsraw_chunk() walk it
 *
 * Return: 0, -ENOENT when @r has no named stream, -EINVAL without @r.
 */
int refs_efsraw_named(const struct refs_efsraw *r, struct refs_efsraw *out)
{
	if (!r || !out)
		return -EINVAL;
	if (!r->named)
		return -ENOENT;
	*out = *r;
	out->size = r->ns_size;
	out->size_stated = true;
	out->sparse = false;
	out->nchunks = r->ns_nchunks;
	out->chunks = r->ns_chunks;
	out->chunks_len = r->ns_chunks_len;
	out->named = false;
	out->ns_name = NULL;
	out->ns_units = 0;
	out->ns_size = 0;
	out->ns_nchunks = 0;
	out->ns_chunks = NULL;
	out->ns_chunks_len = 0;
	return 0;
}

/* The chunk whose record starts at @pos; @r was checked by the parser */
static int chunk_at(const struct refs_efsraw *r, u32 idx, size_t pos,
		    struct refs_efsraw_chunk *c, size_t *next)
{
	const u8 *p;
	u32 rlen, nclu, cs;

	if (!refs_in_bounds(r->chunks_len, pos, REFS_EFSRAW_REC_HDR))
		return -EINVAL;
	p = r->chunks + pos;
	rlen = refs_le32(p);
	if (rlen < REFS_EFSRAW_REC_HDR ||
	    !refs_in_bounds(r->chunks_len, pos, rlen))
		return -EINVAL;
	c->off = (u64)idx * REFS_EFSRAW_CHUNK;
	c->real = refs_le32(p + DATA_REAL_OFF);
	if (c->real > REFS_EFSRAW_CHUNK)
		c->real = REFS_EFSRAW_CHUNK;
	cs = p[DATA_CLUSTER_OFF] == CLUSTER_LOG2_4K ? 4096 : 65536;
	nclu = (c->real + cs - 1) / cs;
	c->present = rec_present(p) & ((1u << nclu) - 1);
	c->ct_len = rlen - REFS_EFSRAW_REC_HDR;
	c->ct = c->ct_len ? p + REFS_EFSRAW_REC_HDR : NULL;
	c->hole = !c->ct_len;
	*next = pos + rlen;
	return 0;
}

/**
 * refs_efsraw_next() - the next chunk of a parsed stream
 * @r: from refs_efsraw_parse()
 * @it: the cursor, zeroed before the first call
 * @c: result
 *
 * Return: 0, -ENOENT after the last chunk, or -EINVAL for a damaged @r.
 */
int refs_efsraw_next(const struct refs_efsraw *r, struct refs_efsraw_iter *it,
		     struct refs_efsraw_chunk *c)
{
	size_t next;
	int ret;

	if (it->idx >= r->nchunks)
		return -ENOENT;
	ret = chunk_at(r, it->idx, it->pos, c, &next);
	if (ret)
		return ret;
	it->idx++;
	it->pos = next;
	return 0;
}

/**
 * refs_efsraw_chunk() - chunk @i of a parsed stream
 * @r: from refs_efsraw_parse()
 * @i: the chunk index; its stream offset is @i * REFS_EFSRAW_CHUNK
 * @c: result
 *
 * Records differ in length (holes, unwritten clusters, F-11), so the
 * stream is walked from its first record (use refs_efsraw_next() to go
 * over all chunks).
 *
 * Return: 0 or -EINVAL when @i is not a chunk of the stream.
 */
int refs_efsraw_chunk(const struct refs_efsraw *r, u32 i,
		      struct refs_efsraw_chunk *c)
{
	struct refs_efsraw_iter it = { 0 };
	size_t next;
	int ret;

	if (i >= r->nchunks)
		return -EINVAL;
	while (it.idx < i) {
		ret = chunk_at(r, it.idx, it.pos, c, &next);
		if (ret)
			return ret;
		it.idx++;
		it.pos = next;
	}
	return chunk_at(r, i, it.pos, c, &next);
}

/**
 * refs_efsraw_folder_len() - the length of a folder's raw stream
 * @body_len: the $EFS body length
 *
 * Return: the bytes refs_efsraw_build_folder() writes.
 */
size_t refs_efsraw_folder_len(u32 body_len)
{
	return RAW_HDR_LEN + NAME_REC_FIXED + sizeof(name_meta) +
	       META_REC_FIXED + (size_t)body_len;
}

/**
 * refs_efsraw_data_name() - the "::$DATA" name record that starts the
 *	data records of a file (F-FEAT-071)
 * @out: gets REFS_EFSRAW_DATA_NAME_LEN bytes
 */
void refs_efsraw_data_name(u8 *out)
{
	memset(out, 0, REFS_EFSRAW_DATA_NAME_LEN);
	refs_put_le32(out, REFS_EFSRAW_DATA_NAME_LEN);
	memcpy(out + 4, tag_ntfs, sizeof(tag_ntfs));
	refs_put_le32(out + NAME_LEN_OFF, sizeof(name_data));
	memcpy(out + NAME_REC_FIXED, name_data, sizeof(name_data));
}

/**
 * refs_efsraw_named_name() - the ":NAME:$DATA" name record that starts the
 *	data records of a named stream (F-FEAT-071, F-FEAT-072 F-5)
 * @name: the stream name, UTF-16LE as stored
 * @units: its length in code units, at least 1
 * @out: gets the record
 * @max: room in @out
 * @len: set to the record's length (48 for "alt", the V sample)
 *
 * The form of the "::$DATA" record: u32 length, the NTFS tag, 12 zero
 * bytes, u32 the name's bytes, the name.
 *
 * Return: 0; -EINVAL for an empty name; -ENOSPC when @out is too small.
 */
int refs_efsraw_named_name(const u8 *name, u16 units, u8 *out, size_t max,
			   size_t *len)
{
	u32 nlen = 2 + 2 * (u32)units + sizeof(name_tail);

	if (!name || !units || !out || !len)
		return -EINVAL;
	if (max < REFS_EFSRAW_NAME_FIXED + nlen)
		return -ENOSPC;
	memset(out, 0, REFS_EFSRAW_NAME_FIXED);
	refs_put_le32(out, REFS_EFSRAW_NAME_FIXED + nlen);
	memcpy(out + 4, tag_ntfs, sizeof(tag_ntfs));
	refs_put_le32(out + NAME_LEN_OFF, nlen);
	out[REFS_EFSRAW_NAME_FIXED] = ':';
	out[REFS_EFSRAW_NAME_FIXED + 1] = 0;
	memcpy(out + REFS_EFSRAW_NAME_FIXED + 2, name, 2 * (size_t)units);
	memcpy(out + REFS_EFSRAW_NAME_FIXED + 2 + 2 * (size_t)units, name_tail,
	       sizeof(name_tail));
	*len = REFS_EFSRAW_NAME_FIXED + nlen;
	return 0;
}

/**
 * refs_efsraw_build_folder() - the raw stream of an encrypted folder
 *	(spec 054 FR-005, F-FEAT-071)
 * @body: the folder's $EFS body (its 0x100 value without the 12-byte
 *	header; refs_efs_read_rec())
 * @body_len: its length
 * @out: gets the stream
 * @max: room in @out
 * @len: set to the stream's length
 *
 * A folder's stream is the header, the "10 19" name record and the
 * metadata record only (F-FEAT-071, V); it holds no data record, so gap
 * F-1 does not touch it.
 *
 * Return: 0; -EINVAL for an empty or too long body; -ENOSPC when @out is
 * too small.
 */
int refs_efsraw_build_folder(const u8 *body, u32 body_len, u8 *out,
			     size_t max, size_t *len)
{
	size_t need = refs_efsraw_folder_len(body_len), at;

	if (!body || !out || !len || !body_len ||
	    body_len > U32_MAX - META_REC_FIXED)
		return -EINVAL;
	if (max < need)
		return -ENOSPC;
	memset(out, 0, need);
	refs_put_le32(out, RAW_MAGIC);
	memcpy(out + 4, raw_magic, sizeof(raw_magic));
	at = RAW_HDR_LEN;
	refs_put_le32(out + at, NAME_REC_FIXED + sizeof(name_meta));
	memcpy(out + at + 4, tag_ntfs, sizeof(tag_ntfs));
	refs_put_le32(out + at + NAME_LEN_OFF, sizeof(name_meta));
	memcpy(out + at + NAME_REC_FIXED, name_meta, sizeof(name_meta));
	at += NAME_REC_FIXED + sizeof(name_meta);
	refs_put_le32(out + at, META_REC_FIXED + body_len);
	memcpy(out + at + 4, tag_gure, sizeof(tag_gure));
	memcpy(out + at + META_REC_FIXED, body, body_len);
	*len = need;
	return 0;
}

/* F-FEAT-072 F-1: the data record header, every byte */
#define DH_LEN_OFF		0x00
#define DH_TAG_OFF		0x04
#define DH_OFF_OFF		0x10
#define DH_MARK_OFF		0x18
#define DH_MARK			0x1F0
#define DH_COV_OFF		0x1C
#define DH_COV2_OFF		0x20
#define DH_LOG_OFF		0x26
#define DH_LOG2_OFF		0x27
#define DH_CL_OFF		0x28
#define DH_FORM_OFF		0x29
#define DH_COUNT_OFF		0x2A
#define DH_ENT_OFF		0x2C
#define DH_EXTD_LEN		0x10
#define DH_FLAG_SPARSE_4K	5
#define DH_FLAG_SPARSE_64K	1
#define DH_FLAG_UNWRITTEN	2
#define DH_FORM_ONE		1	/* EncryptionFormat: one entry */
#define DH_FORM_CLUSTER		3	/* EncryptionFormat: one per cluster */

static const u8 tag_extd[4] = { 'E', 'X', 'T', 'D' };

/* @n rounded up to the 512-byte ciphertext unit (F-FEAT-045) */
static u32 unit_up(u32 n)
{
	return (n + REFS_EFSRAW_UNIT - 1) / REFS_EFSRAW_UNIT * REFS_EFSRAW_UNIT;
}

/* ceil(log2(@n)) for @n >= 1: 8,192 gives 13, 8,250 gives 14, 511 gives 9 */
static u8 log2_up(u32 n)
{
	u8 l = 0;

	while (l < 32 && ((u64)1 << l) < n)
		l++;
	return l;
}

/**
 * refs_efsraw_data_hdr() - the 0x200-byte header of a data record
 *	(spec 054 FR-005, FR-009; F-FEAT-072 F-1 and F-11, V at 4 and 64 KiB)
 * @hdr: gets REFS_EFSRAW_REC_HDR bytes
 * @off: the chunk's offset in the stream, a multiple of REFS_EFSRAW_CHUNK
 * @size: the stream size
 * @cluster_size: 4096 or 65536, the only ReFS cluster sizes
 * @sparse: the file is sparse
 * @present: bit i set when cluster i of the chunk holds data (bits 0 to
 *	15 at 4 KiB, bit 0 at 64 KiB); bits past the chunk's clusters are
 *	ignored, so REFS_EFSRAW_ALL is a chunk without hole or unwritten
 *	cluster
 * @payload: set to the ciphertext bytes that follow the header
 *
 * Every byte follows F-1 and F-11 (header +0x10 on is ENCRYPTED_DATA_INFO):
 * +0x00 the record length, +0x04 "GURE", +0x10 the offset, +0x18 0x1F0,
 * +0x1C and +0x20 the covered bytes, min(64 KiB, size - offset), +0x28
 * log2 of the cluster size, +0x2A the entry count, the u32 entries, then
 * "EXTD", u32 0x10 and the flag; every other byte is zero. An entry is 0
 * for a hole or an unwritten cluster, else the bytes of the file in it
 * rounded up to 512. The forms:
 *
 * - per cluster (+0x29 3, +0x26 and +0x27 log2 of the cluster size, one
 *   entry per covered cluster): a sparse file at 4 KiB (flag 5) and a
 *   chunk of a file that is not sparse holding an unwritten cluster (flag
 *   2);
 * - one entry (+0x29 1): a sparse file at 64 KiB (+0x26 and +0x27 16,
 *   flag 1) and a chunk of a file that is not sparse without unwritten
 *   cluster (+0x26 and +0x27 ceil(log2(covered)), flag 0).
 *
 * The meaning of the flag is not known; the values are copied as stated.
 *
 * Return: 0; -EINVAL for another cluster size, an offset that is not a
 * chunk's or not below @size.
 */
int refs_efsraw_data_hdr(u8 *hdr, u64 off, u64 size, u32 cluster_size,
			 bool sparse, u16 present, u32 *payload)
{
	u32 cov, n, i, at, ent, left, nclu, all, sum = 0;
	bool per_cluster;
	u8 cl, flag = 0;

	if (!hdr || !payload || off % REFS_EFSRAW_CHUNK || off >= size)
		return -EINVAL;
	if (cluster_size == 4096)
		cl = CLUSTER_LOG2_4K;
	else if (cluster_size == 65536)
		cl = CLUSTER_LOG2_64K;
	else
		return -EINVAL;
	cov = size - off < REFS_EFSRAW_CHUNK ? (u32)(size - off) :
	      REFS_EFSRAW_CHUNK;
	nclu = (cov + cluster_size - 1) / cluster_size;
	all = (1u << nclu) - 1;
	present &= all;
	if (sparse)
		per_cluster = cl == CLUSTER_LOG2_4K;
	else
		per_cluster = present != all;
	memset(hdr, 0, REFS_EFSRAW_REC_HDR);
	memcpy(hdr + DH_TAG_OFF, tag_gure, sizeof(tag_gure));
	refs_put_le64(hdr + DH_OFF_OFF, off);
	refs_put_le32(hdr + DH_MARK_OFF, DH_MARK);
	hdr[DH_CL_OFF] = cl;
	if (per_cluster) {
		n = nclu;
		hdr[DH_LOG_OFF] = cl;
		hdr[DH_FORM_OFF] = DH_FORM_CLUSTER;
		flag = sparse ? DH_FLAG_SPARSE_4K : DH_FLAG_UNWRITTEN;
		for (i = 0; i < n; i++) {
			left = cov - i * cluster_size;
			ent = 0;
			if (present & (1u << i))
				ent = unit_up(left < cluster_size ? left :
					      cluster_size);
			refs_put_le32(hdr + DH_ENT_OFF + 4 * i, ent);
			sum += ent;
		}
	} else {
		n = 1;
		hdr[DH_FORM_OFF] = DH_FORM_ONE;
		hdr[DH_LOG_OFF] = sparse ? CLUSTER_LOG2_64K : log2_up(cov);
		flag = sparse ? DH_FLAG_SPARSE_64K : 0;
		if (present)
			sum = unit_up(cov);
		refs_put_le32(hdr + DH_ENT_OFF, sum);
	}
	hdr[DH_LOG2_OFF] = hdr[DH_LOG_OFF];
	hdr[DH_COUNT_OFF] = n;
	refs_put_le32(hdr + DH_COV_OFF, cov);
	refs_put_le32(hdr + DH_COV2_OFF, cov);
	at = DH_ENT_OFF + 4 * n;
	memcpy(hdr + at, tag_extd, sizeof(tag_extd));
	refs_put_le32(hdr + at + 4, DH_EXTD_LEN);
	refs_put_le32(hdr + at + 8, flag);
	refs_put_le32(hdr + DH_LEN_OFF, REFS_EFSRAW_REC_HDR + sum);
	*payload = sum;
	return 0;
}

/*
 * The clusters of a data record that hold data (F-11): from the entries,
 * a single entry standing for every covered cluster; REFS_EFSRAW_ALL for
 * a single entry that is not 0
 */
static u16 rec_present(const u8 *rec)
{
	u32 n = rec[DH_COUNT_OFF], i;
	u16 present = 0;

	if (n > DATA_ENTS_MAX)
		return 0;
	if (rec[DH_FORM_OFF] == DH_FORM_ONE)
		return n == 1 && refs_le32(rec + DH_ENT_OFF) ? REFS_EFSRAW_ALL : 0;
	for (i = 0; i < n; i++)
		if (refs_le32(rec + DH_ENT_OFF + 4 * i))
			present |= 1u << i;
	return present;
}

/**
 * refs_efsraw_data_hdr_ok() - does a data record's header follow F-1, F-11
 * @rec: the record (at least REFS_EFSRAW_REC_HDR bytes)
 * @size: the stream size
 * @cluster_size: the cluster size of the record (+0x28)
 * @sparse: the file is sparse
 *
 * The header is rebuilt by refs_efsraw_data_hdr() from its offset and its
 * entries, and compared byte for byte: a restore takes only headers whose
 * every byte has a rule (F-FEAT-072 F-1, F-11).
 *
 * Return: 0 when equal; -EINVAL otherwise.
 */
int refs_efsraw_data_hdr_ok(const u8 *rec, u64 size, u32 cluster_size,
			    bool sparse)
{
	u8 want[REFS_EFSRAW_REC_HDR];
	u32 payload;

	if (!rec)
		return -EINVAL;
	if (refs_efsraw_data_hdr(want, refs_le64(rec + DH_OFF_OFF), size,
				 cluster_size, sparse, rec_present(rec),
				 &payload))
		return -EINVAL;
	return memcmp(want, rec, REFS_EFSRAW_REC_HDR) ? -EINVAL : 0;
}

/*
 * F-FEAT-072 F-2: the change journal of a raw restore (Windows'
 * WriteEncryptedFileRaw). A file: File create (attributes 0x24), Basic info change
 * (0x20), Encryption change (0x4020), Data extend (0x4020, 0x4220 when
 * sparse) and the same with Close; a folder: File create (0x14), Basic
 * info change (0x10), Encryption change (0x4010) and Close. A file with
 * a named stream adds Stream change (0x248102) and Named data extend
 * (0x248122) before the Close, whose reason is then 0x80248122 (F-2, spec
 * 054 F-8).
 */
static const struct refs_efsraw_usn usn_file[] = {
	{ 0x100, 0x24 },
	{ 0x8100, 0x20 },
	{ 0x48100, 0x4020 },
	{ 0x48102, 0x4020 },
	{ 0x80048102, 0x4020 },
};

static const struct refs_efsraw_usn usn_named[] = {
	{ 0x100, 0x24 },
	{ 0x8100, 0x20 },
	{ 0x48100, 0x4020 },
	{ 0x48102, 0x4020 },
	{ 0x248102, 0x4020 },
	{ 0x248122, 0x4020 },
	{ 0x80248122, 0x4020 },
};

static const struct refs_efsraw_usn usn_dir[] = {
	{ 0x100, 0x14 },
	{ 0x8100, 0x10 },
	{ 0x48100, 0x4010 },
	{ 0x80048100, 0x4010 },
};

/**
 * refs_efsraw_journal() - the journal records of a raw restore
 * @dir: a folder stream
 * @sparse: a sparse file (0x200 from the Data extend record on)
 * @named: the file has named streams
 * @out: gets the records in order
 * @max: room in @out
 * @n: set to the number of records
 *
 * Return: 0; -ENOSPC when @max is too small.
 */
int refs_efsraw_journal(bool dir, bool sparse, bool named,
			struct refs_efsraw_usn *out, u32 max, u32 *n)
{
	const struct refs_efsraw_usn *t = usn_file;
	u32 cnt = ARRAY_SIZE(usn_file), i;

	if (!out || !n)
		return -EINVAL;
	if (dir) {
		t = usn_dir;
		cnt = ARRAY_SIZE(usn_dir);
	} else if (named) {
		t = usn_named;
		cnt = ARRAY_SIZE(usn_named);
	}
	if (max < cnt)
		return -ENOSPC;
	for (i = 0; i < cnt; i++) {
		out[i] = t[i];
		/* a sparse file shows 0x4220 from the Data extend on */
		if (!dir && sparse && (t[i].reason & REFS_EFSRAW_USN_EXTEND))
			out[i].attr |= REFS_EFSRAW_ATTR_SPARSE;
	}
	*n = cnt;
	return 0;
}

/*
 * The restore writer's pieces (spec 054 T008; F-FEAT-039 (c) to (e),
 * F-FEAT-072 F-1 (c) and F-3). Data stream table summary in the 3.7 form
 * (3.7 and 3.14): +0x00 the summary word, +0x04 0x28, +0x28 the flags.
 */
#define ER_SUM_WORD	0x00
#define ER_SUM_AREA_OFF	0x04
#define ER_SUM_AREA	0x28
#define ER_SUM_FLAGS	0x28
#define ER_SUM_LEN	0x2C
#define ER_SUM_ONE	0x00000001u
#define ER_SUM_EFS	0x40000000u
#define ER_SUM_EFS_WORD	4

/**
 * refs_efsraw_restore_ok() - is @r a stream the restore writer takes
 * @r: a stream refs_efsraw_parse() checked
 * @cluster_size: the target volume's cluster size
 *
 * The writer takes a folder (below) or a file (with at most one named
 * stream that is not empty and not sparse, F-5, as the parser checks)
 * whose data records, the named stream's included, were written for
 * @cluster_size (F-1: +0x28 is the source's cluster size). The size is
 * the last record's offset plus its covered bytes for every file (F-11,
 * V on EXP-885/886). A file that is not sparse with an unwritten cluster
 * (F-11 flag 2) is taken: its restore writes one 0x840 row per such
 * cluster, as Windows' (F-FEAT-072 F-13).
 *
 * A folder stream (the header, the "10 19" name record and the metadata
 * record, F-FEAT-071) has no data record and is taken as it is: the
 * restore makes a new, empty folder with its $EFS (F-FEAT-072 F-2, F-4;
 * spec 054 T010).
 *
 * Return: 0; -EOPNOTSUPP for a folder stream with data records or a file
 * (or its named stream) of 2^32 bytes or more (F-FEAT-078); -EINVAL for a
 * cluster size other than @cluster_size or a size not stated.
 */
int refs_efsraw_restore_ok(const struct refs_efsraw *r, u32 cluster_size)
{
	struct refs_efsraw nsr;
	int ret;

	if (!r || (cluster_size != 4096 && cluster_size != 65536))
		return -EINVAL;
	if (r->kind == REFS_EFSRAW_FOLDER)
		return r->nchunks || r->named ? -EOPNOTSUPP : 0;
	if (r->kind != REFS_EFSRAW_FILE)
		return -EOPNOTSUPP;
	if (!r->size_stated && !r->sparse)
		return -EINVAL;
	if (r->nchunks && (1u << r->cluster_log2) != cluster_size)
		return -EINVAL;
	/* F-FEAT-078 (c): 2^32 bytes or more, Windows cannot restore it */
	if (r->size >= REFS_EFSRAW_SIZE_MAX)
		return -EOPNOTSUPP;
	if (r->named) {
		ret = refs_efsraw_named(r, &nsr);
		if (ret)
			return ret;
		if (nsr.nchunks && (1u << nsr.cluster_log2) != cluster_size)
			return -EINVAL;
		if (nsr.size >= REFS_EFSRAW_SIZE_MAX)
			return -EOPNOTSUPP;
	}
	return 0;
}

/**
 * refs_efsraw_clusters() - the clusters of one chunk that hold data, as the
 *	restore writes them (F-FEAT-072 F-1 (c), F-11)
 * @c: a chunk of a stream refs_efsraw_restore_ok() took
 * @cluster_size: the volume's cluster size
 * @out: gets the clusters of @c->present, in order
 * @max: room in @out
 * @len: set to the bytes written to @out, whole clusters
 *
 * Per cluster holding data its ciphertext as the stream holds it (the
 * cluster size, the file's last cluster its bytes rounded up to 512),
 * then zeros to the end of the cluster: Windows' restore leaves zeros
 * there, not the fill of the disk and not ciphertext. A chunk without
 * data gives no cluster (@len 0).
 *
 * Return: 0; -EINVAL for a chunk whose ciphertext is not what its entries
 * state; -ENOSPC when @max is too small.
 */
int refs_efsraw_clusters(const struct refs_efsraw_chunk *c, u32 cluster_size,
			 u8 *out, u32 max, u32 *len)
{
	u32 nclu, i, ent, left, at = 0, want = 0;

	if (!c || !out || !len ||
	    (cluster_size != 4096 && cluster_size != 65536) ||
	    !c->real || c->real > REFS_EFSRAW_CHUNK)
		return -EINVAL;
	nclu = (c->real + cluster_size - 1) / cluster_size;
	if (c->present >> nclu || (!c->present != !c->ct) ||
	    c->ct_len > REFS_EFSRAW_CHUNK)
		return -EINVAL;
	for (i = 0; i < nclu; i++) {
		if (!(c->present & (1u << i)))
			continue;
		left = c->real - i * cluster_size;
		ent = unit_up(left < cluster_size ? left : cluster_size);
		if (at + ent > c->ct_len)
			return -EINVAL;
		if (want + cluster_size > max)
			return -ENOSPC;
		memcpy(out + want, c->ct + at, ent);
		memset(out + want + ent, 0, cluster_size - ent);
		at += ent;
		want += cluster_size;
	}
	if (at != c->ct_len)
		return -EINVAL;
	*len = want;
	return 0;
}

/**
 * refs_efsraw_sum_marks() - mark a data stream table summary as the one of
 *	an encrypted file (F-FEAT-039 (c), (d))
 * @sum: the summary in the 3.7 form (3.7 and 3.14), at least 0x2C bytes
 * @len: its length
 *
 * Sets the summary word +0x00 to 4 and the flag 0x40000000 (0x40000001;
 * 0xC0000001 on a sparse summary, F-FEAT-039 (d)).
 *
 * Return: 0; -EINVAL for a summary not in the 3.7 form, without bit 0x1,
 * or already marked.
 */
int refs_efsraw_sum_marks(u8 *sum, u32 len)
{
	u32 flags;

	if (!sum || len < ER_SUM_LEN ||
	    refs_le32(sum + ER_SUM_AREA_OFF) != ER_SUM_AREA)
		return -EINVAL;
	flags = refs_le32(sum + ER_SUM_FLAGS);
	if (!(flags & ER_SUM_ONE) || (flags & ER_SUM_EFS) ||
	    refs_le32(sum + ER_SUM_WORD))
		return -EINVAL;
	refs_put_le32(sum + ER_SUM_WORD, ER_SUM_EFS_WORD);
	refs_put_le32(sum + ER_SUM_FLAGS, flags | ER_SUM_EFS);
	return 0;
}

/**
 * refs_efsraw_ext_flags() - the row flags of a restored extent
 * @integrity: the target is in a folder with integrity on (F-3)
 * @flags: set to 0x850 (F-FEAT-039 (e))
 *
 * Return: 0; -EOPNOTSUPP with @integrity (0x8D0 rows and the table's
 * integrity mark of F-3 are not built, so an integrity folder is refused).
 */
int refs_efsraw_ext_flags(bool integrity, u16 *flags)
{
	if (!flags)
		return -EINVAL;
	if (integrity)
		return -EOPNOTSUPP;
	*flags = REFS_EFSRAW_EXT;
	return 0;
}

/* The logical key of the $EFS row (F-FEAT-042), after the 8-byte prefix */
static const u8 efs_key[16] = { 0x02, 0x00, 0x00, 0x80, 0x00, 0x01, 0x05,
				0x00, '$', 0, 'E', 0, 'F', 0, 'S', 0 };
#define EFS_PREFIX	8	/* u32 total, u32 offset (F-REC-027) */

/**
 * refs_efsraw_efs_rows_buf() - the bytes refs_efsraw_efs_rows() needs
 * @body_len: the $EFS body length
 * @part: the most value bytes of one row (refs_wres_part_len())
 * @n: set to the number of rows
 *
 * Return: the buffer length, 0 for a bad argument.
 */
u32 refs_efsraw_efs_rows_buf(u32 body_len, u32 part, u32 *n)
{
	u32 vlen = VAL_HDR + body_len;

	if (!n || !part || body_len > REFS_EFSRAW_BODY_MAX)
		return 0;
	*n = (vlen + part - 1) / part;
	return vlen + *n * (EFS_PREFIX + (u32)sizeof(efs_key));
}

/**
 * refs_efsraw_efs_rows() - the 0x100 rows of a restored encrypted entry
 *	(F-FEAT-039 (b), F-FEAT-042, F-REC-043)
 * @body: the $EFS body of the raw stream (refs_efsraw.body)
 * @body_len: its length
 * @part: the most value bytes of one row (refs_wres_part_len() of the
 *	16-byte key); a longer value is cut into parts, each key with the
 *	8-byte prefix (u32 total, u32 offset, F-REC-027)
 * @rows: gets the rows in key order
 * @max: room in @rows
 * @n: set to the number of rows
 * @buf: storage for the value and the keys (refs_efsraw_efs_rows_buf())
 * @buflen: its length
 *
 * The value is the 12-byte header (u32 0, u32 the body length, u32 the
 * body offset 0x0C) and the body as the stream carries it. The key is the
 * composite form of 3.14 records (F-FEAT-042); the simple form was never
 * seen, so the caller refuses records with simple keys.
 *
 * Return: 0; -EINVAL for a bad argument, -ENOSPC when @rows or @buf is
 * too small.
 */
int refs_efsraw_efs_rows(const u8 *body, u32 body_len, u32 part,
			 struct refs_row *rows, u32 max, u32 *n, u8 *buf,
			 u32 buflen)
{
	u32 vlen = VAL_HDR + body_len, need, nr, off, at, i;

	if (!body || !body_len || !rows || !n || !buf)
		return -EINVAL;
	need = refs_efsraw_efs_rows_buf(body_len, part, &nr);
	if (!need)
		return -EINVAL;
	if (nr > max || need > buflen)
		return -ENOSPC;
	refs_put_le32(buf, 0);
	refs_put_le32(buf + VAL_BODY_LEN_OFF, body_len);
	refs_put_le32(buf + VAL_BODY_OFF_OFF, VAL_HDR);
	memcpy(buf + VAL_HDR, body, body_len);
	at = vlen;
	for (i = 0, off = 0; i < nr; i++, off += part) {
		u8 *k = buf + at;

		refs_put_le32(k, vlen);
		refs_put_le32(k + 4, off);
		memcpy(k + EFS_PREFIX, efs_key, sizeof(efs_key));
		rows[i] = (struct refs_row){
			.key = k, .key_len = EFS_PREFIX + sizeof(efs_key),
			.val = buf + off,
			.val_len = vlen - off < part ? vlen - off : part };
		at += EFS_PREFIX + sizeof(efs_key);
	}
	*n = nr;
	return 0;
}
