/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_efsraw.h - the raw EFS backup stream (spec 054; docs/format/
 * features.md F-FEAT-071): what Windows' raw backup interface gives for an
 * encrypted file or folder. The parser checks the whole stream and points
 * into it, so nothing is allocated and nothing needs freeing. No
 * cryptography: the ciphertext is handed on as it is.
 */
#ifndef REFS_EFSRAW_H
#define REFS_EFSRAW_H

#include "refs_env.h"

#define REFS_EFSRAW_CHUNK	65536	/* the stream is cut in 64 KiB chunks */
/*
 * F-FEAT-078: Windows makes no usable raw stream of a file of 2^32 bytes
 * or more and cannot restore one; the restore refuses such files
 */
#define REFS_EFSRAW_SIZE_MAX	0x100000000ULL
#define REFS_EFSRAW_UNIT	512	/* ciphertext unit (F-FEAT-045) */
#define REFS_EFSRAW_REC_HDR	0x200	/* header of a data record */
#define REFS_EFSRAW_DATA_NAME_LEN 42	/* the "::$DATA" name record */
#define REFS_EFSRAW_NAME_FIXED	28	/* length, tag, 12 zero bytes, u32 */
#define REFS_EFSRAW_NAME_MAX	255	/* units of a stream name (F-WR-064) */
#define REFS_EFSRAW_ALL		0xFFFF	/* every cluster of a chunk holds data */

/* What a raw stream describes */
enum refs_efsraw_kind {
	REFS_EFSRAW_FILE,	/* an encrypted file: the stream follows */
	REFS_EFSRAW_FOLDER,	/* an encrypted folder: only its $EFS */
};

/**
 * struct refs_efsraw - a checked raw stream
 * @kind: enum refs_efsraw_kind
 * @body: the $EFS body, the body of the file's 0x100 row without its
 *	12-byte value header (points into the parsed buffer)
 * @body_len: its length
 * @efs_version: the $EFS version (2 or 4), as refs_efs_parse() read it
 * @size: the file size, the last data record's offset plus its covered
 *	bytes (0 for a folder and for an empty file; F-FEAT-072 F-11)
 * @size_stated: @size is the file size (always, since F-11)
 * @cluster_log2: log2 of the cluster size of the source (0x0C or 0x10);
 *	0 when the stream has no data record
 * @sparse: the data records have the sparse form of F-1 and F-11 (flag 5
 *	or 1)
 * @nchunks: the number of data records (chunks), 0 for a folder
 * @chunks: the first data record (points into the parsed buffer)
 * @chunks_len: the bytes from @chunks to the end of its data records
 * @named: the file has one named stream (F-FEAT-072 F-5)
 * @ns_name: its name, UTF-16LE, without ':' and ":$DATA" (points into the
 *	parsed buffer)
 * @ns_units: its length in code units (1 to REFS_EFSRAW_NAME_MAX)
 * @ns_size: the named stream's size
 * @ns_nchunks: its data records (at least one)
 * @ns_chunks: the first of them
 * @ns_chunks_len: the bytes from @ns_chunks to the end of the buffer
 *
 * Valid while the buffer that refs_efsraw_parse() read is.
 */
struct refs_efsraw {
	enum refs_efsraw_kind kind;
	const u8 *body;
	u32 body_len;
	u32 efs_version;
	u64 size;
	bool size_stated;
	u8 cluster_log2;
	bool sparse;
	u32 nchunks;
	const u8 *chunks;
	size_t chunks_len;
	bool named;
	const u8 *ns_name;
	u16 ns_units;
	u64 ns_size;
	u32 ns_nchunks;
	const u8 *ns_chunks;
	size_t ns_chunks_len;
};

/**
 * struct refs_efsraw_chunk - one 64 KiB chunk of the stream
 * @off: the chunk's offset in the stream (index * REFS_EFSRAW_CHUNK)
 * @real: the stream bytes the chunk covers (header +0x1C, F-11:
 *	min(64 KiB, size - offset) in every chunk)
 * @present: bit i set when covered cluster i of the chunk holds data
 *	(bits 0 to 15 at 4 KiB, bit 0 at 64 KiB); a clear bit is a hole of
 *	a sparse file or an unwritten cluster of one that is not (F-11)
 * @ct: the ciphertext (points into the parsed buffer); NULL without data
 * @ct_len: its length, the sum of the entries: per cluster of @present
 *	the cluster size, the file's last cluster its bytes rounded up to
 *	REFS_EFSRAW_UNIT; 0 without data
 * @hole: a chunk without data (no payload)
 */
struct refs_efsraw_chunk {
	u64 off;
	u32 real;
	u16 present;
	const u8 *ct;
	u32 ct_len;
	bool hole;
};

/**
 * struct refs_efsraw_iter - a cursor over the chunks, O(1) per step
 * @idx: the index of the chunk the next call gives
 * @pos: its offset from refs_efsraw.chunks
 */
struct refs_efsraw_iter {
	u32 idx;
	size_t pos;
};

int refs_efsraw_parse(const u8 *buf, size_t len, struct refs_efsraw *r);
int refs_efsraw_named(const struct refs_efsraw *r, struct refs_efsraw *out);
int refs_efsraw_chunk(const struct refs_efsraw *r, u32 i,
		      struct refs_efsraw_chunk *c);
int refs_efsraw_next(const struct refs_efsraw *r, struct refs_efsraw_iter *it,
		     struct refs_efsraw_chunk *c);
/* F-FEAT-072 F-2 (USN reasons of F-USN-008) */
#define REFS_EFSRAW_USN_EXTEND	0x2	/* Data extend */
#define REFS_EFSRAW_ATTR_SPARSE	0x200

/**
 * struct refs_efsraw_usn - one journal record of a raw restore
 * @reason: the USN reason bits
 * @attr: the attributes the record carries
 */
struct refs_efsraw_usn {
	u32 reason;
	u32 attr;
};

int refs_efsraw_data_hdr(u8 *hdr, u64 off, u64 size, u32 cluster_size,
			 bool sparse, u16 present, u32 *payload);
int refs_efsraw_data_hdr_ok(const u8 *rec, u64 size, u32 cluster_size,
			    bool sparse);
int refs_efsraw_journal(bool dir, bool sparse, bool named,
			struct refs_efsraw_usn *out, u32 max, u32 *n);
size_t refs_efsraw_folder_len(u32 body_len);
void refs_efsraw_data_name(u8 *out);
int refs_efsraw_named_name(const u8 *name, u16 units, u8 *out, size_t max,
			   size_t *len);
/* Row flags of a restored extent: encrypted data (F-FEAT-039 (e)) */
#define REFS_EFSRAW_EXT		0x850

int refs_efsraw_restore_ok(const struct refs_efsraw *r, u32 cluster_size);
int refs_efsraw_clusters(const struct refs_efsraw_chunk *c, u32 cluster_size,
			 u8 *out, u32 max, u32 *len);
int refs_efsraw_sum_marks(u8 *sum, u32 len);
int refs_efsraw_ext_flags(bool integrity, u16 *flags);
/* The longest $EFS body a restore writes (ours: a value cut in parts) */
#define REFS_EFSRAW_BODY_MAX	65536
struct refs_row;
u32 refs_efsraw_efs_rows_buf(u32 body_len, u32 part, u32 *n);
int refs_efsraw_efs_rows(const u8 *body, u32 body_len, u32 part,
			 struct refs_row *rows, u32 max, u32 *n, u8 *buf,
			 u32 buflen);
int refs_efsraw_build_folder(const u8 *body, u32 body_len, u8 *out,
			     size_t max, size_t *len);

#endif /* REFS_EFSRAW_H */
