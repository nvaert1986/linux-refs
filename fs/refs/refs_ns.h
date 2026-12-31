/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_ns.h - the namespace: directories, entries, lookups (spec 004,
 * docs/format/namespace.md).
 */
#ifndef REFS_NS_H
#define REFS_NS_H

#include "refs_record.h"
#include "refs_volume.h"

/* The root directory (F-OBJ-022) */
#define REFS_NS_ROOT		0x600

/* Path resolution limits (spec 004 FR-034) */
#define REFS_NS_MAX_COMPONENTS	4096
/* Longest name a lookup copies back: 255 code units, as Windows allows */
#define REFS_NS_NAME_MAX	255

/* A directory record's flag: names in it are case-sensitive (F-NS-024) */
#define REFS_NS_CASE_SENSITIVE	0x2

/* refs_ns_list() flags */
#define REFS_NS_INFO		0x1	/* resolve each entry's record */

/**
 * struct refs_ns - a namespace on an open volume
 * @vol: the volume (not owned)
 * @upcase: the volume's upcase table (F-NS-023)
 */
struct refs_ns {
	struct refs_volume *vol;
	u16 *upcase;
};

/**
 * struct refs_entry - one name in a directory (spec 004 FR-012, FR-013,
 *	FR-030); the name points into a page and is valid only during the
 *	callback or until the next call
 * @name: UTF-16LE name as stored
 * @name_len: length in code units
 * @subtype: 1 (the value is the file record) or 2 (a reference)
 * @file_number: the record's file number (F-REC-022) or, for a reference,
 *	its file number (F-NS-010); 0 for directories. With @dir_id it
 *	locates the record; the file's identity is refs_entry_id().
 * @dir_id: the directory holding the record, or the directory's own
 *	object ID
 * @is_dir: a subdirectory
 * @ref_reparse_tag: reparse tag of a reference (F-NS-016), 0 otherwise
 * @rec: the record, when resolved
 * @rec_err: 0 when @rec is valid, else why it could not be resolved
 */
struct refs_entry {
	const u8 *name;
	u16 name_len;
	u8 subtype;
	u64 file_number;
	u64 dir_id;
	bool is_dir;
	u32 ref_reparse_tag;
	struct refs_record rec;
	int rec_err;
};

/**
 * struct refs_file_id - what identifies a file or directory: the file ID
 *	Windows reports (F-NS-020, F-REC-023), see refs_entry_id()
 * @dir: high half: the directory ID
 * @number: low half: the file number; 0 for a directory
 * @moved: a file moved to another directory on 3.4: @dir and @number are
 *	its original file ID (F-REC-023). Moved files form a key space of
 *	their own, so they never share an identity with an unmoved file. Not
 *	set for a moved 1.x file, whose ID is unique as it is (F-V1X-053);
 *	set for a 1.x record without a file ID, known by its location only.
 */
struct refs_file_id {
	u64 dir;
	u64 number;
	bool moved;
};

typedef int (*refs_entry_fn)(void *ctx, const struct refs_entry *e);

/**
 * struct refs_recval - a copy of a record value (spec 005 T005)
 * @val: the value: index root, standard information, the record's table
 * @len: its length (at most one page)
 * @holder: object ID of the directory whose table holds the row; the
 *	record's child pages carry it as table ID (F-REC-008)
 * @rec: the parsed record (schema, standard information)
 */
struct refs_recval {
	u8 *val;
	u32 len;
	u64 holder;
	struct refs_record rec;
};

int refs_ns_open(struct refs_volume *vol, struct refs_ns **out);
void refs_ns_close(struct refs_ns *ns);
int refs_ns_row_entry(const struct refs_row *row, u64 dir_id,
		      struct refs_entry *e);
int refs_ns_row_entry_ex(const struct refs_row *row, u64 dir_id, bool v1x,
			 struct refs_entry *e);
void refs_entry_id(const struct refs_entry *e, struct refs_file_id *id);
void refs_entry_key(const struct refs_entry *e, u64 *dir, u64 *number);
int refs_ns_stat_dir(struct refs_ns *ns, u64 dir_id, struct refs_record *r);
int refs_ns_parent(struct refs_ns *ns, u64 dir_id, u64 *parent);
int refs_ns_list(struct refs_ns *ns, u64 dir_id, unsigned int flags,
		 refs_entry_fn fn, void *ctx);
int refs_ns_link_record(struct refs_ns *ns, u64 file_number, u64 dir_id,
			struct refs_record *r);
int refs_ns_lookup(struct refs_ns *ns, u64 dir_id, const u8 *name,
		   u16 name_len, struct refs_entry *out, u8 *namebuf);
int refs_ns_find_id(struct refs_ns *ns, u64 dir_id,
		    const struct refs_file_id *want, const u8 *hint,
		    u16 hint_len, struct refs_entry *out, u8 *namebuf);
int refs_ns_lookup_scan(struct refs_ns *ns, u64 dir_id, const u8 *name,
			u16 name_len, struct refs_entry *out, u8 *namebuf);
int refs_ns_key_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		    u16 blen, int *res);
int refs_ns_key_cmp_nocase(const void *ctx, const u8 *a, u16 alen,
			   const u8 *b, u16 blen, int *res);
refs_key_cmp refs_ns_cmp_of(u8 vkey, bool nocase);
int refs_ns_resolve(struct refs_ns *ns, const u8 *path, u16 path_len,
		    struct refs_entry *out, u8 *namebuf);
int refs_ns_record(struct refs_ns *ns, const struct refs_entry *e,
		   struct refs_recval *rv);
void refs_recval_free(struct refs_recval *rv);

#endif /* REFS_NS_H */
