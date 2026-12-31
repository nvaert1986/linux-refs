/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wrec.h - records of the namespace writer (spec 034 part C): the
 * standard information, the rows inside a directory record and the new
 * file and directory records, shared by the operations and mkfs.refs.
 */
#ifndef REFS_WREC_H
#define REFS_WREC_H

#include "refs_env.h"

struct refs_vbr;
struct refs_row;

/* Length of the standard information (F-REC-009) */
#define REFS_WREC_SI_LEN	0x80
/* Room a caller gives refs_wrec_i30_row() and refs_wrec_name_row() */
#define REFS_WREC_ROWBUF	1280
/* Room a caller gives refs_wrec_new_file() and refs_wrec_new_dir() */
#define REFS_WREC_MAX		4096

/* Where a record's standard information starts (F-REC-009) */
#define REFS_WREC_SI0		0x28
/* Standard information offsets (F-REC-010 to F-REC-026) */
#define REFS_WREC_SI_CTIME	0x00
#define REFS_WREC_SI_WTIME	0x08
#define REFS_WREC_SI_CHTIME	0x10
#define REFS_WREC_SI_ATIME	0x18
#define REFS_WREC_SI_ATTR	0x20
#define REFS_WREC_SI_FLAGS	0x24
#define REFS_WREC_SI_SEC	0x28
#define REFS_WREC_SI_SIZE	0x30
#define REFS_WREC_SI_ALLOC	0x38
#define REFS_WREC_SI_USN	0x40
#define REFS_WREC_SI_EA		0x50	/* F-REC-020 */
#define REFS_WREC_SI_REPARSE	0x54	/* F-REC-021 */
#define REFS_WREC_SI_NUMBER	0x58
#define REFS_WREC_SI_ORIG	0x60
#define REFS_WREC_SI_LINKS	0x70
#define REFS_WREC_SI_STREAM_ID	0x74	/* the last stream ID given (F-REC-025) */

/* Attribute bits the writer names (F-NS-022, F-WR-063) */
#define REFS_WREC_ATTR_ARCHIVE		0x20
#define REFS_WREC_ATTR_NOT_INDEXED	0x2000
#define REFS_WREC_ATTR_EFS		0x4000	/* F-FEAT-041, F-WR-084 */
#define REFS_WREC_ATTR_INTEGRITY	0x8000
#define REFS_WREC_ATTR_EA		0x40000	/* F-REC-020, F-NS-017 */
#define REFS_WREC_ATTR_DIR_FORM		0x10000000
/* ReFS flags at +0x24 (F-REC-015) */
#define REFS_WREC_FLAG_CASE		0x2
#define REFS_WREC_FLAG_RESIDENT		0x8

/*
 * A field of the standard information that refs_wrec_patch_si() changes;
 * where it is depends on the version (the facts are those of 3.x, 1.x:
 * F-V1X-018)
 */
enum refs_wrec_field {
	REFS_WREC_F_CTIME,	/* creation time, u64 (F-REC-010) */
	REFS_WREC_F_WTIME,	/* last write time, u64 (F-REC-011) */
	REFS_WREC_F_CHTIME,	/* change time, u64 (F-REC-012) */
	REFS_WREC_F_ATIME,	/* last access time, u64 (F-REC-013) */
	REFS_WREC_F_ATTR,	/* attributes, u32 (F-REC-014) */
	REFS_WREC_F_SIZE,	/* file size, u64 (F-REC-017) */
	REFS_WREC_F_ALLOC,	/* allocated size, u64 (F-REC-018) */
	REFS_WREC_F_USN,	/* USN, u64 (F-REC-019) */
	REFS_WREC_F_JOURNAL,	/* journal ID, u64 (F-REC-019) */
	REFS_WREC_F_NUMBER,	/* a file's number, u64 (F-REC-022) */
	REFS_WREC_F_COUNTER,	/* a folder's counter, u64 (F-REC-022) */
	REFS_WREC_F_ORIG_NUMBER, /* 3.4 original file number, u64 (F-REC-023) */
	REFS_WREC_F_ORIG_DIR,	/* 3.4 original directory, u64 (F-REC-023) */
	REFS_WREC_F_LINKS,	/* link count, u32 (F-REC-024), 1.x u16 */
	REFS_WREC_F_FLAGS,	/* ReFS flags, u32 (F-REC-015) */
	REFS_WREC_F_SEC,	/* hash, index of the descriptor (F-REC-016) */
	REFS_WREC_F_EA,		/* EA size, u32 (F-REC-020) */
	REFS_WREC_F_REPARSE,	/* reparse tag, u32 (F-REC-021) */
	REFS_WREC_F_STREAM_ID,	/* 3.14: last stream ID, u32 (F-REC-025) */
	REFS_WREC_F_HOME,	/* 1.x: the first folder, u64 (F-V1X-053) */
	REFS_WREC_F_COUNT
};

/**
 * struct refs_wrec_si - the fields of a standard information
 *	(F-REC-010 to F-REC-026); every byte not named here is 0
 * @times: creation, last write, change and last access time (FILETIME)
 * @attr: attributes (+0x20)
 * @flags: ReFS flags (+0x24)
 * @sd_hash: security reference: the hash (+0x28), 0 for none
 * @sd_index: security reference: the index (+0x2C)
 * @size: file size (+0x30)
 * @alloc: allocated size (+0x38)
 * @usn: USN (+0x40)
 * @journal: journal ID (+0x48)
 * @number: file number or a directory's counter (+0x58)
 * @orig_number: 3.4 moved file: its first file number (+0x60)
 * @orig_dir: 3.4 moved file: its first directory (+0x68)
 * @links: link count (+0x70)
 */
struct refs_wrec_si {
	u64 times[4];
	u32 attr;
	u32 flags;
	u32 sd_hash;
	u32 sd_index;
	u64 size;
	u64 alloc;
	u64 usn;
	u64 journal;
	u64 number;
	u64 orig_number;
	u64 orig_dir;
	u32 links;
};

/**
 * struct refs_wrec_n38 - the parts of a 3.4 0x38 name row that are not
 *	its name and parent (F-WR-043, F-WR-110)
 * @time: the four times at data +0x10 (0: zeros, as at format)
 * @attr: the attributes at data +0x40 (0: zero, as at format)
 * @val_len: the value's stored length
 * @word3: 0 for 3.4's form; else, on a 3.4 volume upgraded to 3.7 or 3.14
 *	(boot sector flag 0x20 clear), the row Windows writes there: key
 *	sub-key 0x80000001, type 0x38, u16 0; the value header's third word
 *	@word3; @time and @attr unused, those bytes and +0x4E/+0x50 zero
 *	(F-WR-125 Q-107 (1))
 */
struct refs_wrec_n38 {
	u64 time;
	u32 attr;
	u32 val_len;
	u32 word3;
};

/**
 * struct refs_wrec_new - what a new file or directory record is built from
 * @holder: object ID of the directory whose table holds the record; for a
 *	directory its own object ID (F-REC-008)
 * @parent: directories: object ID of the parent (the name row)
 * @time: the operation time (FR-004)
 * @parent_attr: the parent directory's attributes (inheritance, FR-016)
 * @parent_flags: the parent directory's ReFS flags (+0x24, FR-016)
 * @sd_hash: security reference: hash (FR-017)
 * @sd_index: security reference: index
 * @number: files: the file number (+0x58)
 * @name: directories: the own name, UTF-16LE
 * @name_units: its length in code units
 */
struct refs_wrec_new {
	u64 holder;
	u64 parent;
	u64 time;
	u32 parent_attr;
	u32 parent_flags;
	u32 sd_hash;
	u32 sd_index;
	u64 number;
	const u8 *name;
	u16 name_units;
};

void refs_wrec_si_put(u8 *si, const struct refs_wrec_si *s);
u32 refs_wrec_inherit(u32 parent_attr, bool dir);
int refs_wrec_i30_row(u8 vkey, struct refs_row *r, u8 *buf, u32 buflen);
u32 refs_wrec_n38_len(u16 units);
u32 refs_wrec_n38_word3(const struct refs_vbr *v);
int refs_wrec_name_row(u8 vkey, u64 parent, const u8 *name, u16 units,
		       const struct refs_wrec_n38 *n38, struct refs_row *r,
		       u8 *buf, u32 buflen);
int refs_wrec_build(const struct refs_vbr *v, u64 table_id, u32 schema,
		    u16 root16, const u8 *si, const struct refs_row *rows,
		    u32 n, u8 *out, u32 max, u32 *len);
int refs_wrec_patch_si(u8 vkey, u8 *rec, u32 len, enum refs_wrec_field f,
		       u64 value);
int refs_wrec_get_si(u8 vkey, const u8 *rec, u32 len, enum refs_wrec_field f,
		     u64 *value);
u64 refs_wrec_peek_si(u8 vkey, const u8 *rec, enum refs_wrec_field f);
void refs_wrec_poke_si(u8 vkey, u8 *rec, enum refs_wrec_field f, u64 value);
int refs_wrec_new_file(const struct refs_vbr *v, const struct refs_wrec_new *in,
		       u8 *out, u32 max, u32 *len);
int refs_wrec_new_dir(const struct refs_vbr *v, const struct refs_wrec_new *in,
		      u8 *out, u32 max, u32 *len);
int refs_wrec_dir_rows(const struct refs_vbr *v, const struct refs_wrec_new *in,
		       struct refs_row *rows, u8 *buf);

#endif /* REFS_WREC_H */
