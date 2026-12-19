/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_attr.h - the attribute rows of file and directory records (spec 005
 * FR-010 to FR-013; docs/format/records.md, streams.md).
 */
#ifndef REFS_ATTR_H
#define REFS_ATTR_H

#include "refs_ns.h"

/* Attribute types this feature uses (F-REC-037 to F-REC-041) */
#define REFS_ATTR_DATA		0x80
#define REFS_ATTR_STREAM	0xB0
#define REFS_ATTR_STREAMSET	0x200
#define REFS_ATTR_LOGGED	0x100	/* named "$EFS" on EFS files (F-FEAT-042) */

/* Key forms (F-REC-028, F-REC-029 to F-REC-034, F-STRM-014) */
enum refs_akey_form {
	REFS_AKEY_SIMPLE,	/* 3.4 records (schema 0x180, 0x190) */
	REFS_AKEY_COMPACT,	/* composite, flag 0x8000 */
	REFS_AKEY_NONCOMPACT,	/* composite, three sub-keys (0x200) */
};

/**
 * struct refs_attr - one attribute of a record
 * @type: attribute type
 * @form: key form (enum refs_akey_form)
 * @nsub: number of sub-keys of a composite key (1 to 3), 0 for simple
 * @name: UTF-16LE name of a 0x90 or 0xB0 attribute, else NULL
 * @name_len: its length in code units
 * @has_elem: @elem holds a stream-set element key (F-REC-056, F-STRM-012)
 * @elem: element ID, parent element ID, third u64 (F-FEAT-012)
 * @has_sid: @stream_id is set (attribute 0x200, F-STRM-012)
 * @stream_id: stream ID of a 0x200 stream set
 * @key: the logical key (after the 8-byte prefix, F-REC-027)
 * @key_len: its length
 * @val: the whole value, joined from all its rows (F-STRM-007)
 * @len: its length
 * @parts: number of rows it came from
 */
struct refs_attr {
	u16 type;
	u8 form;
	u8 nsub;
	const u8 *name;
	u16 name_len;
	bool has_elem;
	u64 elem[3];
	bool has_sid;
	u64 stream_id;
	const u8 *key;
	u16 key_len;
	const u8 *val;
	u32 len;
	u32 parts;
};

/**
 * struct refs_value - an attribute value that is not an embedded table
 *	(F-REC-043, F-REC-079): resident data or stream, a reference to a
 *	non-resident stream, or a snapshot
 * @flags: the u32 at +0x00 (F-FEAT-026); a snapshot of a sparse file
 *	(0x9C000000) is given as REFS_VAL_SNAPSHOT with @snap_sparse set
 * @alloc: allocated size (+0x18)
 * @size: size (+0x20)
 * @vdl: valid data length (+0x28)
 * @data: resident data (flags 0), @size bytes
 * @stream_id: stream ID of a reference (flags 0x10000000, F-STRM-016)
 * @snap_elem: layer of a snapshot (flags 0x1C000000, F-FEAT-016)
 * @snap_time: the time it was taken (FILETIME, UTC; F-FEAT-062)
 * @snap_sparse: the snapshot's value had the sparse bit (F-FEAT-062)
 * @efs: a reference with the encrypted bit (0x50000000, a named stream
 *	of an encrypted file, F-FEAT-072 F-5); given as REFS_VAL_REFERENCE,
 *	only by refs_attr_value_efs()
 */
struct refs_value {
	u32 flags;
	u64 alloc;
	u64 size;
	u64 vdl;
	const u8 *data;
	u32 stream_id;
	u64 snap_elem;
	u64 snap_time;
	bool snap_sparse;
	bool efs;
};

#define REFS_VAL_RESIDENT	0x00000000	/* F-FEAT-026 */
#define REFS_VAL_REFERENCE	0x10000000	/* F-STRM-011 */
#define REFS_VAL_SNAPSHOT	0x1C000000	/* F-FEAT-016 */
#define REFS_VAL_SNAP_SPARSE	0x9C000000	/* F-FEAT-062 */
#define REFS_VAL_EFS_BIT	0x40000000	/* F-FEAT-039 (d), F-FEAT-072 F-5 */

typedef int (*refs_attr_fn)(void *ctx, const struct refs_attr *a);

int refs_attr_key(const u8 *key, u16 len, bool simple, struct refs_attr *a);
bool refs_attr_set_header(const u8 *key, u16 len);
int refs_attr_iter(struct refs_volume *vol, const struct refs_recval *rv,
		   refs_attr_fn fn, void *ctx);
int refs_attr_value(const struct refs_attr *a, u16 data_csum,
		    struct refs_value *v);
int refs_attr_value_efs(const struct refs_attr *a, u16 data_csum,
			struct refs_value *v);
bool refs_attr_simple_keys(u32 schema);

#endif /* REFS_ATTR_H */
