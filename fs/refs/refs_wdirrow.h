/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wdirrow.h - the rows of a directory table that the namespace writer
 * builds (spec 034 T011): 0x10, 0x20 (named form, forms 1 and 2), 0x30
 * sub-type 1 and 2, 0x40.
 */
#ifndef REFS_WDIRROW_H
#define REFS_WDIRROW_H

#include "refs_env.h"

/* Key types of a directory table (F-NS-002 to F-NS-005) */
#define REFS_WDIR_KEY_OWN	0x10
#define REFS_WDIR_KEY_ID	0x20
#define REFS_WDIR_KEY_NAME	0x30
#define REFS_WDIR_KEY_REC40	0x40

/* Lengths (F-NS-002 to F-NS-005, F-WR-026) */
#define REFS_WDIR_OWN_KEY_LEN	4
#define REFS_WDIR_ID_KEY_LEN	24
#define REFS_WDIR_REC40_KEY_LEN	24
#define REFS_WDIR_FWD_LEN	24
#define REFS_WDIR_NAME_KEY_MAX	(4 + 2 * 255)
#define REFS_WDIR_NAMED_MAX	(16 + 2 * 255)
#define REFS_WDIR_REF_MAX	84

/* Sub-types of a 0x30 row (F-NS-008, F-NS-009) */
#define REFS_WDIR_SUB_RECORD	1
#define REFS_WDIR_SUB_REF	2

/* Forms of a 24-byte 0x20 value (F-WR-026, F-NS-042) */
#define REFS_WDIR_FWD_MOVED	1	/* 3.4: moved, (1, new number, new dir) */
#define REFS_WDIR_FWD_REC40	2	/* a 0x40 record: (2, number, dir) */

/**
 * struct refs_wdir_ref - the fields of a sub-type 2 reference value
 *	(F-NS-010 to F-NS-017); every other byte is 0
 * @number: file number; 0 for a directory
 * @dir: the subdirectory's object ID, or the directory holding the 0x40
 *	record of a file
 * @times: the record's four times
 * @alloc: allocated size
 * @size: file size (0 for a directory)
 * @attr: attributes with the directory form 0x10000000 (F-NS-022)
 * @reparse: reparse tag of a directory symlink or junction, else 0
 */
struct refs_wdir_ref {
	u64 number;
	u64 dir;
	u64 times[4];
	u64 alloc;
	u64 size;
	u32 attr;
	u32 reparse;
};

void refs_wdir_own_key(u8 *k);
void refs_wdir_id_key(u64 number, u8 *k);
void refs_wdir_id_key_1x(u64 dir, u64 number, u8 *k);
int refs_wdir_id_named(const u8 *name, u16 units, u8 *val, u32 *len);
void refs_wdir_id_fwd(u64 form, u64 number, u64 dir, u8 *val);
int refs_wdir_name_key(u16 subtype, const u8 *name, u16 units, u8 *k,
		       u16 *len);
void refs_wdir_rec40_key(u64 number, u64 dir, u8 *k);
int refs_wdir_ref_val(u32 len, const struct refs_wdir_ref *r, u8 *val);

#endif /* REFS_WDIRROW_H */
