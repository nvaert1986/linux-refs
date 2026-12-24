/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_record.h - file and directory records: the standard information of
 * an embedded record table (docs/format/records.md, spec 004 FR-020 to
 * FR-022).
 */
#ifndef REFS_RECORD_H
#define REFS_RECORD_H

#include "refs_shim.h"

/**
 * struct refs_times - the four times of a record, FILETIME (100 ns since
 *	1601-01-01 UTC, stored as given, F-NS-021)
 * @creation: creation time (F-REC-010)
 * @write: last write time (F-REC-011)
 * @change: change time (F-REC-012)
 * @access: last access time (F-REC-013)
 */
struct refs_times {
	u64 creation;
	u64 write;
	u64 change;
	u64 access;
};

/**
 * struct refs_record - the standard information of a record
 * @is_dir: a directory record (F-REC-004), else a file record (F-REC-003)
 * @v1x: a 1.x record; its schema ID does not tell, 3.1 files have the same
 * @schema: the record's schema ID
 * @t: times
 * @attributes: Windows attributes as Windows reports them (F-NS-022)
 * @attributes_raw: attributes as stored (F-REC-014)
 * @flags_raw: ReFS flags as stored (F-REC-015; meaning not verified)
 * @size: file size (F-REC-017)
 * @alloc_size: allocated size (F-REC-018)
 * @reparse_tag: reparse tag (F-REC-021), 0 when none
 * @file_number: file number (F-REC-022); 0 for directory records, whose
 *	field holds something else on 3.4 and 3.7
 * @orig_number: original file number (F-REC-023): the number a file
 *	moved to another directory on 3.4 had in its first directory; 0
 *	otherwise, and always 0 for directory and 1.x records
 * @orig_dir: original directory (F-REC-023): that first directory's
 *	object ID; 0 as @orig_number
 * @home_dir: 1.x files only: object ID of the folder the file was created
 *	in, which stays when the file moves (F-V1X-018, F-V1X-019): with
 *	@file_number the file ID Windows reports. 0 when the record names no
 *	folder there, and always 0 for directory and 3.x records
 * @link_count: number of names (F-REC-024)
 * @sec_hash: hash of the record's security descriptor row (F-REC-016,
 *	F-WR-044); 0 on ReFS 1.x (not read there)
 * @sec_index: that row's index (F-REC-016)
 */
struct refs_record {
	bool is_dir;
	bool v1x;
	u32 schema;
	struct refs_times t;
	u32 attributes;
	u32 attributes_raw;
	u32 flags_raw;
	u64 size;
	u64 alloc_size;
	u32 reparse_tag;
	u64 file_number;
	u64 orig_number;
	u64 orig_dir;
	u64 home_dir;
	u32 link_count;
	u32 sec_hash;
	u32 sec_index;
};

/* Which record kinds refs_record_parse() accepts */
enum refs_rec_kind {
	REFS_REC_FILE,
	REFS_REC_DIR,
	REFS_REC_ANY,
};

int refs_record_parse(const u8 *val, u32 len, enum refs_rec_kind kind,
		      struct refs_record *r);
int refs_record_parse_ex(const u8 *val, u32 len, enum refs_rec_kind kind,
			 bool v1x, struct refs_record *r);

#endif /* REFS_RECORD_H */
